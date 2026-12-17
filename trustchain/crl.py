"""Révocation par liste de certificats révoqués (CRL, RFC 5280 §5).

L'autorité intermédiaire publie une CRL signée qui liste les numéros de série
des certificats qu'elle a émis et qui ne doivent plus être acceptés.

Choix :
- La CRL est signée par la clé de l'intermédiaire (ECDSA P-256 + SHA-256,
  ou ML-DSA pour une hiérarchie post-quantique).
- Durée de validité courte (7 jours) : passé nextUpdate, la CRL est périmée
  et le validateur la refuse plutôt que de faire confiance à une vieille liste.
- Extensions : cRLNumber (croît à chaque publication) et
  authorityKeyIdentifier ; chaque entrée porte un motif (cRLReason).
- Une CRL n'est acceptée que si son émetteur correspond à l'émetteur du
  certificat, si sa signature est valide et si l'autorité a le droit
  keyUsage cRLSign.
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path
from typing import Iterable, Sequence

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from trustchain.pki import Identity, signature_hash

CRL_VALIDITY_DAYS = 7


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _serial(entry: x509.Certificate | int) -> int:
    return entry.serial_number if isinstance(entry, x509.Certificate) else int(entry)


def create_crl(
    issuer: Identity,
    revoked: Iterable[x509.Certificate | int] = (),
    *,
    reason: x509.ReasonFlags = x509.ReasonFlags.key_compromise,
    crl_number: int = 1,
    last_update: dt.datetime | None = None,
    next_update: dt.datetime | None = None,
    validity_days: int = CRL_VALIDITY_DAYS,
    signing_key=None,
) -> x509.CertificateRevocationList:
    """Émet une CRL signée par `issuer` listant les certificats `revoked`.

    `signing_key` permet de forcer une autre clé (CRL à signature invalide).
    """
    last_update = last_update or (_now() - dt.timedelta(minutes=5))
    next_update = next_update or (last_update + dt.timedelta(days=validity_days))

    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer.cert.subject)
        .last_update(last_update)
        .next_update(next_update)
        .add_extension(x509.CRLNumber(crl_number), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.key.public_key()),
            critical=False,
        )
    )
    for entry in revoked:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(_serial(entry))
            .revocation_date(last_update)
            .add_extension(x509.CRLReason(reason), critical=False)
            .build()
        )
    key = signing_key or issuer.key
    return builder.sign(key, signature_hash(key))


def revoke(
    crl: x509.CertificateRevocationList,
    issuer: Identity,
    cert: x509.Certificate | int,
    reason: x509.ReasonFlags = x509.ReasonFlags.key_compromise,
) -> x509.CertificateRevocationList:
    """Publie une nouvelle CRL : anciennes entrées + `cert`, cRLNumber + 1."""
    number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    last_update = _now() - dt.timedelta(minutes=5)

    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer.cert.subject)
        .last_update(last_update)
        .next_update(last_update + dt.timedelta(days=CRL_VALIDITY_DAYS))
        .add_extension(x509.CRLNumber(number + 1), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.key.public_key()),
            critical=False,
        )
    )
    for old in crl:
        builder = builder.add_revoked_certificate(old)
    builder = builder.add_revoked_certificate(
        x509.RevokedCertificateBuilder()
        .serial_number(_serial(cert))
        .revocation_date(last_update)
        .add_extension(x509.CRLReason(reason), critical=False)
        .build()
    )
    return builder.sign(issuer.key, signature_hash(issuer.key))


# --- Vérification -------------------------------------------------------------


def _check_crl(
    crl: x509.CertificateRevocationList,
    issuer_cert: x509.Certificate,
    now: dt.datetime,
) -> None:
    """Vérifie qu'une CRL est authentique et à jour, lève ValueError sinon."""
    issuer = issuer_cert.subject.rfc4514_string()
    try:
        ku = issuer_cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise ValueError(f"KeyUsage absent sur l'émetteur de CRL '{issuer}'") from exc
    if not ku.crl_sign:
        raise ValueError(f"L'émetteur '{issuer}' ne possède pas cRLSign")
    if not crl.is_signature_valid(issuer_cert.public_key()):
        raise ValueError(f"Signature de CRL invalide pour '{issuer}'")
    if now < crl.last_update_utc:
        raise ValueError(f"CRL de '{issuer}' pas encore valide")
    if crl.next_update_utc is None or now > crl.next_update_utc:
        raise ValueError(f"CRL de '{issuer}' périmée (nextUpdate dépassé)")


def check_revocation(
    cert: x509.Certificate,
    issuer_cert: x509.Certificate,
    crls: Sequence[x509.CertificateRevocationList],
    *,
    now: dt.datetime | None = None,
    require_crl: bool = False,
) -> None:
    """Lève ValueError si `cert` est révoqué d'après une CRL de son émetteur.

    Seules les CRL dont l'émetteur est celui du certificat sont prises en
    compte. Sans CRL correspondante, le certificat passe, sauf si
    `require_crl` est vrai (politique stricte, « hard fail »).
    """
    now = now or _now()
    matching = [c for c in crls if c.issuer == issuer_cert.subject]
    if not matching:
        if require_crl:
            raise ValueError(
                f"Aucune CRL disponible pour '{issuer_cert.subject.rfc4514_string()}'"
            )
        return
    for crl in matching:
        _check_crl(crl, issuer_cert, now)
        entry = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
        if entry is not None:
            try:
                motif = entry.extensions.get_extension_for_class(x509.CRLReason).value.reason.value
            except x509.ExtensionNotFound:
                motif = "non précisé"
            raise ValueError(
                f"Certificat '{cert.subject.rfc4514_string()}' révoqué "
                f"(série {cert.serial_number:x}, motif : {motif})"
            )


# --- Sauvegarde PEM -------------------------------------------------------------


def save_crl(crl: x509.CertificateRevocationList, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))


def load_crl(path: Path) -> x509.CertificateRevocationList:
    return x509.load_pem_x509_crl(path.read_bytes())
