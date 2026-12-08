"""Attaque : un certificat final utilisé comme autorité.

Scénario : l'attaquant possède un certificat final légitime (ici celui du
serveur, émis par l'intermédiaire) et sa clé privée. Il s'en sert pour signer
un faux certificat au nom de `banque.example`. La chaîne présentée est alors :

    faux banque.example  <--signé par--  serveur (CA=False)  <--  intermédiaire  <--  racine

Toutes les signatures sont valides. Seule l'extension basicConstraints du
certificat serveur (CA=False) interdit de l'utiliser comme autorité. Un
validateur qui oublie ce contrôle accepte donc la chaîne : c'est la faille
qui a touché Internet Explorer et d'autres bibliothèques au début des
années 2000.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from typing import Sequence

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.x509.oid import ExtendedKeyUsageOID

from trustchain import pki
from trustchain.testbench import TrapCase, openssl_available, run_openssl
from trustchain.validator import ValidationResult, validate_chain

TARGET_HOSTNAME = "banque.example"


def forge_certificate(
    signer: pki.Identity, hostname: str = TARGET_HOSTNAME
) -> pki.Identity:
    """Fabrique un faux certificat serveur pour `hostname`, signé par `signer`.

    `signer` est un certificat final : il n'a pas le droit de signer, mais
    rien dans la signature elle-même ne l'en empêche.
    """
    key = pki.generate_key()
    cert = pki.issue_certificate(
        pki.make_name(hostname, org="Banque"),
        key,
        signer,
        extended_key_usage=[ExtendedKeyUsageOID.SERVER_AUTH],
        san_dns=[hostname],
    )
    return pki.Identity(cert, key)


# --- Validateur naïf ----------------------------------------------------------------


def _hostname_in_san(cert: x509.Certificate, hostname: str) -> bool:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return False
    return hostname.lower() in [n.lower() for n in san.get_values_for_type(x509.DNSName)]


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        return False
    return bc.ca


def naive_validate_chain(
    chain: Sequence[x509.Certificate],
    trusted_roots: Sequence[x509.Certificate],
    *,
    expected_hostname: str | None = None,
    now: dt.datetime | None = None,
    check_basic_constraints: bool = False,
) -> ValidationResult:
    """Validateur volontairement vulnérable.

    Il vérifie les signatures, le chaînage des noms, les dates et le nom
    d'hôte, mais pas si chaque émetteur a le droit d'être une autorité
    (basicConstraints, keyUsage keyCertSign, pathLen).

    `check_basic_constraints=True` ajoute ce seul contrôle : c'est la
    correction minimale, qui suffit à bloquer l'attaque.
    """
    now = now or dt.datetime.now(dt.timezone.utc)
    if not chain:
        return ValidationResult(False, "Chaîne de certificats vide")

    roots = [r for r in trusted_roots if r.subject == chain[-1].issuer]
    if not roots:
        return ValidationResult(False, "Racine de confiance introuvable")
    full_chain = list(chain) + [roots[0]]

    for cert in full_chain:
        if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
            return ValidationResult(False, f"'{cert.subject.rfc4514_string()}' hors validité")

    for subj, issuer in zip(full_chain, full_chain[1:]):
        if check_basic_constraints and not _is_ca(issuer):
            return ValidationResult(
                False, f"'{issuer.subject.rfc4514_string()}' n'est pas une autorité (CA=False)"
            )
        try:
            subj.verify_directly_issued_by(issuer)  # noms + signature, rien d'autre
        except (InvalidSignature, ValueError, TypeError) as exc:
            return ValidationResult(
                False, f"Signature invalide pour '{subj.subject.rfc4514_string()}' : {exc}"
            )

    if expected_hostname and not _hostname_in_san(chain[0], expected_hostname):
        return ValidationResult(False, f"Nom d'hôte '{expected_hostname}' absent du SAN")

    return ValidationResult(True, "Chaîne acceptée (sans contrôle des droits d'autorité)")


# --- Scénario complet ---------------------------------------------------------------


@dataclass
class AttackResult:
    forged: pki.Identity
    chain: list[x509.Certificate]
    naive: ValidationResult
    naive_fixed: ValidationResult
    trustchain: ValidationResult
    openssl: ValidationResult | None  # None si openssl est absent


def run_attack(h: pki.Hierarchy | None = None, *, with_openssl: bool = True) -> AttackResult:
    """Forge le faux certificat avec le certificat serveur et le soumet aux validateurs."""
    h = h or pki.build_hierarchy()
    forged = forge_certificate(h.server)
    chain = [forged.cert, h.server.cert, h.intermediate.cert]
    roots = [h.root.cert]

    naive = naive_validate_chain(chain, roots, expected_hostname=TARGET_HOSTNAME)
    naive_fixed = naive_validate_chain(
        chain, roots, expected_hostname=TARGET_HOSTNAME, check_basic_constraints=True
    )
    trustchain = validate_chain(
        chain,
        roots,
        expected_hostname=TARGET_HOSTNAME,
        required_eku=ExtendedKeyUsageOID.SERVER_AUTH,
    )
    openssl = None
    if with_openssl and openssl_available():
        case = TrapCase(
            "attaque", "faux banque.example", chain, roots, expected_valid=False,
            hostname=TARGET_HOSTNAME, eku=ExtendedKeyUsageOID.SERVER_AUTH,
        )
        openssl = run_openssl(case)
    return AttackResult(forged, chain, naive, naive_fixed, trustchain, openssl)
