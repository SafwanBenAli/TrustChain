"""Validateur de chaîne de confiance X.509."""

from __future__ import annotations

import datetime as dt
import ipaddress
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.x509.oid import ExtensionOID, SignatureAlgorithmOID

from trustchain.crl import check_revocation

# Extensions que le validateur sait interpréter. Une extension critique hors
# de cette liste doit faire refuser le certificat (RFC 5280, §4.2).
HANDLED_EXTENSIONS = {
    ExtensionOID.BASIC_CONSTRAINTS,
    ExtensionOID.KEY_USAGE,
    ExtensionOID.EXTENDED_KEY_USAGE,
    ExtensionOID.SUBJECT_ALTERNATIVE_NAME,
    ExtensionOID.SUBJECT_KEY_IDENTIFIER,
    ExtensionOID.AUTHORITY_KEY_IDENTIFIER,
}


@dataclass(frozen=True)
class ValidationResult:
    valid: bool
    reason: str


def load_pem_certificates(path: Path) -> list[x509.Certificate]:
    """Charge un ou plusieurs certificats X.509 depuis un fichier PEM."""
    certs = x509.load_pem_x509_certificates(path.read_bytes())
    if not certs:
        raise ValueError(f"Aucun certificat trouvé dans {path}")
    return certs


# Clé publique ML-DSA -> OID de signature attendu (RFC 9881)
_MLDSA_OIDS = {
    mldsa.MLDSA44PublicKey: SignatureAlgorithmOID.ML_DSA_44,
    mldsa.MLDSA65PublicKey: SignatureAlgorithmOID.ML_DSA_65,
    mldsa.MLDSA87PublicKey: SignatureAlgorithmOID.ML_DSA_87,
}


def _verify_signature(cert: x509.Certificate, issuer_cert: x509.Certificate) -> None:
    """Vérifie la signature de `cert` par `issuer_cert`.

    La PKI TrustChain émet des certificats ECDSA, et ML-DSA pour la chaîne
    post-quantique : tout autre algorithme est refusé plutôt que vérifié par
    du code jamais testé. Pour ML-DSA, l'OID annoncé dans le certificat doit
    correspondre au jeu de paramètres de la clé de l'émetteur.
    """
    pub = issuer_cert.public_key()
    subject = cert.subject.rfc4514_string()
    try:
        if isinstance(pub, ec.EllipticCurvePublicKey) and cert.signature_hash_algorithm:
            pub.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                ec.ECDSA(cert.signature_hash_algorithm),
            )
        elif mldsa_oid := next(
            (oid for cls, oid in _MLDSA_OIDS.items() if isinstance(pub, cls)), None
        ):
            if cert.signature_algorithm_oid != mldsa_oid:
                raise ValueError(
                    f"Algorithme de signature de '{subject}' incohérent avec la clé "
                    f"ML-DSA de son émetteur"
                )
            pub.verify(cert.signature, cert.tbs_certificate_bytes)
        else:
            raise ValueError(
                f"Algorithme de signature non supporté pour '{subject}' "
                f"(seuls ECDSA et ML-DSA sont acceptés)"
            )
    except InvalidSignature as exc:
        raise ValueError(
            f"Signature invalide pour '{subject}' "
            f"par '{issuer_cert.subject.rfc4514_string()}'"
        ) from exc


def _get_basic_constraints(cert: x509.Certificate) -> x509.BasicConstraints:
    try:
        ext = cert.extensions.get_extension_for_class(x509.BasicConstraints)
    except x509.ExtensionNotFound as exc:
        raise ValueError(
            f"Extension basicConstraints absente sur '{cert.subject.rfc4514_string()}'"
        ) from exc
    return ext.value


def _check_critical_extensions(cert: x509.Certificate) -> None:
    for ext in cert.extensions:
        if ext.critical and ext.oid not in HANDLED_EXTENSIONS:
            raise ValueError(
                f"Extension critique non prise en charge ({ext.oid.dotted_string}) "
                f"sur '{cert.subject.rfc4514_string()}'"
            )


def _check_validity_dates(cert: x509.Certificate, now: dt.datetime) -> None:
    if now < cert.not_valid_before_utc:
        raise ValueError(
            f"Certificat '{cert.subject.rfc4514_string()}' pas encore valide "
            f"(not_valid_before={cert.not_valid_before_utc.isoformat()})"
        )
    if now > cert.not_valid_after_utc:
        raise ValueError(
            f"Certificat '{cert.subject.rfc4514_string()}' expiré "
            f"(not_valid_after={cert.not_valid_after_utc.isoformat()})"
        )


def _check_ca_key_usage(issuer_cert: x509.Certificate) -> None:
    try:
        ku = issuer_cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise ValueError(
            f"Extension KeyUsage absente sur l'autorité '{issuer_cert.subject.rfc4514_string()}'"
        ) from exc
    if not ku.key_cert_sign:
        raise ValueError(
            f"L'émetteur '{issuer_cert.subject.rfc4514_string()}' ne possède pas key_cert_sign"
        )


def _check_leaf_key_usage(leaf: x509.Certificate) -> None:
    """Le certificat final signe le handshake TLS : il lui faut digitalSignature.

    Sans extension keyUsage, aucun usage n'est restreint (RFC 5280, §4.2.1.3).
    """
    try:
        ku = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return
    if not ku.digital_signature:
        raise ValueError(
            f"KeyUsage digitalSignature absent sur '{leaf.subject.rfc4514_string()}'"
        )


def _check_extended_key_usage(
    cert: x509.Certificate, required_eku: x509.ObjectIdentifier | None
) -> None:
    if required_eku is None:
        return
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise ValueError(
            f"ExtendedKeyUsage absent sur '{cert.subject.rfc4514_string()}'"
        ) from exc
    if required_eku not in eku:
        raise ValueError(
            f"ExtendedKeyUsage {required_eku.dotted_string} absent sur "
            f"'{cert.subject.rfc4514_string()}'"
        )


def _check_hostname(cert: x509.Certificate, hostname: str) -> None:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound as exc:
        raise ValueError(
            f"SubjectAlternativeName absent sur '{cert.subject.rfc4514_string()}'"
        ) from exc

    target = hostname.strip().lower()
    try:
        target_ip = ipaddress.ip_address(target)
        matched = any(ip == target_ip for ip in san.get_values_for_type(x509.IPAddress))
    except ValueError:
        dns_names = [d.lower() for d in san.get_values_for_type(x509.DNSName)]
        matched = target in dns_names

    if not matched:
        raise ValueError(
            f"Nom d'hôte '{hostname}' absent du SubjectAlternativeName de "
            f"'{cert.subject.rfc4514_string()}'"
        )


def validate_chain(
    chain: Sequence[x509.Certificate],
    trusted_roots: Sequence[x509.Certificate],
    *,
    expected_hostname: str | None = None,
    required_eku: x509.ObjectIdentifier | None = None,
    now: dt.datetime | None = None,
    crls: Sequence[x509.CertificateRevocationList] | None = None,
    require_crl: bool = False,
) -> ValidationResult:
    """Valide une chaîne ordonnée [leaf, ..., intermédiaire] contre des racines de confiance.

    Si `crls` est fourni, chaque certificat de la chaîne est confronté à la
    CRL de son émetteur (signature, fraîcheur, numéro de série révoqué).
    `require_crl=True` refuse la chaîne quand une CRL manque.
    """
    if not chain:
        return ValidationResult(False, "Chaîne de certificats vide")
    if not trusted_roots:
        return ValidationResult(False, "Aucune autorité racine de confiance fournie")

    ref_time = now if now is not None else dt.datetime.now(dt.timezone.utc)
    if ref_time.tzinfo is None:
        ref_time = ref_time.replace(tzinfo=dt.timezone.utc)

    try:
        leaf = chain[0]
        leaf_bc = _get_basic_constraints(leaf)
        if leaf_bc.ca:
            return ValidationResult(False, "Le certificat feuille ne doit pas avoir CA=True")

        _check_validity_dates(leaf, ref_time)
        _check_leaf_key_usage(leaf)
        _check_extended_key_usage(leaf, required_eku)
        if expected_hostname is not None:
            _check_hostname(leaf, expected_hostname)

        last_cert = chain[-1]
        if last_cert in trusted_roots:
            full_chain = list(chain)
        else:
            matching_roots = [r for r in trusted_roots if r.subject == last_cert.issuer]
            if not matching_roots:
                return ValidationResult(
                    False,
                    f"Racine de confiance introuvable pour '{last_cert.issuer.rfc4514_string()}'",
                )
            full_chain = list(chain) + [matching_roots[0]]

        seen_serials = set()
        for cert in full_chain:
            if cert.serial_number in seen_serials:
                return ValidationResult(False, "Boucle détectée dans la chaîne de certificats")
            seen_serials.add(cert.serial_number)
            _check_validity_dates(cert, ref_time)
            _check_critical_extensions(cert)

        for idx in range(len(full_chain) - 1):
            subj = full_chain[idx]
            issuer = full_chain[idx + 1]

            if subj.issuer != issuer.subject:
                return ValidationResult(
                    False,
                    f"Rupture de chaîne entre '{subj.subject.rfc4514_string()}' "
                    f"et '{issuer.subject.rfc4514_string()}'",
                )

            issuer_bc = _get_basic_constraints(issuer)
            if not issuer_bc.ca:
                return ValidationResult(
                    False,
                    f"Émetteur sans CA=True : '{issuer.subject.rfc4514_string()}'",
                )

            _check_ca_key_usage(issuer)

            downstream_intermediaries = idx
            if (
                issuer_bc.path_length is not None
                and downstream_intermediaries > issuer_bc.path_length
            ):
                return ValidationResult(
                    False,
                    f"Contrainte pathLen={issuer_bc.path_length} dépassée pour "
                    f"'{issuer.subject.rfc4514_string()}'",
                )

            _verify_signature(subj, issuer)

            if crls is not None:
                check_revocation(
                    subj, issuer, crls, now=ref_time, require_crl=require_crl
                )

        root_cert = full_chain[-1]
        _verify_signature(root_cert, root_cert)

    except ValueError as exc:
        return ValidationResult(False, str(exc))

    return ValidationResult(True, "Chaîne valide")
