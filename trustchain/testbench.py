"""Banc de test de certificats piégés.

Chaque cas fournit une chaîne, les racines de confiance, le contexte de
vérification (nom d'hôte, usage, CRL) et le verdict attendu. Le banc passe
chaque cas à notre validateur puis à `openssl verify`, et compare les trois :
verdict attendu, verdict TrustChain, verdict OpenSSL.

Les certificats sont fabriqués à la volée avec `pki.issue_certificate`, à
partir d'une hiérarchie légitime (racine, intermédiaire, serveur, client).
"""

from __future__ import annotations

import datetime as dt
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

from trustchain import pki
from trustchain.crl import create_crl
from trustchain.validator import ValidationResult, validate_chain

# Correspondance usage étendu -> option -purpose d'openssl verify
_OPENSSL_PURPOSE = {
    ExtendedKeyUsageOID.SERVER_AUTH: "sslserver",
    ExtendedKeyUsageOID.CLIENT_AUTH: "sslclient",
}


@dataclass
class TrapCase:
    name: str
    description: str
    chain: list[x509.Certificate]
    roots: list[x509.Certificate]
    expected_valid: bool
    hostname: str | None = None
    eku: x509.ObjectIdentifier | None = None
    crls: list[x509.CertificateRevocationList] = field(default_factory=list)
    # Divergence connue et assumée entre notre politique et celle d'OpenSSL
    openssl_note: str | None = None


@dataclass
class BenchRow:
    case: TrapCase
    trustchain: ValidationResult
    openssl: ValidationResult | None  # None si openssl est absent

    @property
    def trustchain_ok(self) -> bool:
        return self.trustchain.valid == self.case.expected_valid

    @property
    def openssl_ok(self) -> bool | None:
        if self.openssl is None:
            return None
        return self.openssl.valid == self.case.expected_valid


# --- Fabrication des cas ----------------------------------------------------------


def build_cases(h: pki.Hierarchy | None = None) -> list[TrapCase]:
    h = h or pki.build_hierarchy()
    inter, root = h.intermediate, h.root
    now = dt.datetime.now(dt.timezone.utc)
    roots = [root.cert]
    SERVER = ExtendedKeyUsageOID.SERVER_AUTH

    def leaf(cn, issuer=inter, san=None, **kw):
        kw.setdefault("extended_key_usage", [SERVER])
        return pki.issue_certificate(
            pki.make_name(cn), pki.generate_key(), issuer,
            san_dns=[cn] if san is None else san, **kw,
        )

    def ca(cn, issuer, **kw):
        key = pki.generate_key()
        cert = pki.issue_certificate(pki.make_name(cn), key, issuer, is_ca=True, **kw)
        return pki.Identity(cert, key)

    cases: list[TrapCase] = []

    def add(name, description, chain, expected, hostname, **kw):
        kw.setdefault("roots", roots)
        kw.setdefault("eku", SERVER)
        cases.append(TrapCase(name, description, chain, expected_valid=expected,
                              hostname=hostname, **kw))

    # 1. Référence : tout est correct, CRL fournie et à jour
    add("valide", "Certificat serveur légitime, CRL à jour",
        [h.server.cert, inter.cert], True, "localhost",
        crls=[create_crl(inter)])

    # 2. Expiré
    add("expire", "Date de fin de validité dépassée",
        [leaf("expire.local", not_before=now - dt.timedelta(days=30),
              not_after=now - dt.timedelta(days=1)), inter.cert],
        False, "expire.local")

    # 3. Pas encore valide
    add("pas_encore_valide", "Date de début de validité dans le futur",
        [leaf("futur.local", not_before=now + dt.timedelta(days=10)), inter.cert],
        False, "futur.local")

    # 4. Mauvais nom d'hôte
    add("mauvais_nom", "Certificat de localhost présenté pour banque.example",
        [h.server.cert, inter.cert], False, "banque.example")

    # 5. Signature invalide (signé par une clé étrangère au nom de l'intermédiaire)
    add("signature_invalide", "Signature qui ne correspond pas à la clé de l'émetteur",
        [leaf("faux.local", signing_key=pki.generate_key()), inter.cert],
        False, "faux.local")

    # 6. Révoqué par la CRL de l'intermédiaire
    revoque = leaf("revoque.local")
    add("revoque", "Numéro de série présent dans la CRL de l'intermédiaire",
        [revoque, inter.cert], False, "revoque.local",
        crls=[create_crl(inter, [revoque])])

    # 7. Certificat final utilisé comme autorité (attaque banque.example)
    add("feuille_comme_autorite",
        "Faux banque.example signé avec la clé du certificat serveur (CA=False)",
        [leaf("banque.example", issuer=h.server), h.server.cert, inter.cert],
        False, "banque.example")

    # 8. Longueur de chemin dépassée (sous-CA sous un intermédiaire pathLen=0)
    sub = ca("Sous-CA", inter, path_length=0)
    add("pathlen_depasse", "Sous-autorité émise par l'intermédiaire (pathLen=0)",
        [leaf("profond.local", issuer=sub), sub.cert, inter.cert],
        False, "profond.local")

    # 9. Auto-signé, absent des racines de confiance
    key = pki.generate_key()
    auto = pki.issue_certificate(
        pki.make_name("auto.local"), key, None,
        san_dns=["auto.local"], extended_key_usage=[SERVER],
    )
    add("auto_signe", "Certificat auto-signé non approuvé", [auto], False, "auto.local")

    # 10. Chaîne menant à une racine pirate inconnue
    pirate_root = pki.create_root_ca("Pirate Root CA")
    pirate_inter = pki.create_intermediate_ca(pirate_root, "Pirate Intermediate CA")
    add("racine_inconnue", "Chaîne complète mais racine absente du magasin",
        [leaf("pirate.local", issuer=pirate_inter), pirate_inter.cert],
        False, "pirate.local")

    # 11. Autorité sans keyCertSign
    no_ku = ca("CA sans keyCertSign", root, path_length=0,
               key_usage={"crl_sign": True})
    add("autorite_sans_keycertsign", "Intermédiaire CA=True mais sans keyCertSign",
        [leaf("noku.local", issuer=no_ku), no_ku.cert], False, "noku.local")

    # 12. Intermédiaire sans basicConstraints
    key = pki.generate_key()
    no_bc_cert = pki.issue_certificate(
        pki.make_name("CA sans basicConstraints"), key, root,
        include_basic_constraints=False,
        key_usage={"key_cert_sign": True, "crl_sign": True},
    )
    no_bc = pki.Identity(no_bc_cert, key)
    add("autorite_sans_basicconstraints",
        "Intermédiaire sans extension basicConstraints",
        [leaf("nobc.local", issuer=no_bc), no_bc.cert], False, "nobc.local")

    # 13. Mauvais usage : certificat client présenté comme serveur
    add("mauvais_usage", "Certificat clientAuth présenté pour un usage serverAuth",
        [leaf("client.local", extended_key_usage=[ExtendedKeyUsageOID.CLIENT_AUTH]),
         inter.cert], False, "client.local")

    # 14. Pas de subjectAltName : le nom n'est que dans le CN
    add("sans_san", "Nom d'hôte uniquement dans le CN, pas de subjectAltName",
        [leaf("cn-seul.local", san=[]), inter.cert], False, "cn-seul.local",
        openssl_note=(
            "OpenSSL retombe sur le CN quand le SAN est absent ; "
            "TrustChain exige le SAN (RFC 6125, comportement des navigateurs)"
        ))

    # 15. Extension critique inconnue (RFC 5280 : doit être refusée)
    add("extension_critique_inconnue", "Extension privée marquée critique",
        [leaf("ext.local", extra_extensions=[(
            x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.55555.1"), b"\x05\x00"),
            True,
        )]), inter.cert], False, "ext.local")

    # 16. Certificat final sans digitalSignature (keyUsage nonRepudiation seul)
    add("feuille_sans_digitalsignature", "keyUsage du serveur sans digitalSignature",
        [leaf("ku.local", key_usage={"content_commitment": True}), inter.cert],
        False, "ku.local")

    return cases


# --- Exécution ----------------------------------------------------------------------


def run_trustchain(case: TrapCase) -> ValidationResult:
    return validate_chain(
        case.chain,
        case.roots,
        expected_hostname=case.hostname,
        required_eku=case.eku,
        crls=case.crls or None,
    )


def openssl_available() -> bool:
    return shutil.which("openssl") is not None


def _pem(certs: Sequence[x509.Certificate]) -> bytes:
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs)


def run_openssl(case: TrapCase) -> ValidationResult:
    """Soumet le cas à `openssl verify` avec les mêmes paramètres."""
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "leaf.pem").write_bytes(_pem(case.chain[:1]))
        (d / "roots.pem").write_bytes(_pem(case.roots))
        cmd = ["openssl", "verify", "-CAfile", str(d / "roots.pem")]
        if len(case.chain) > 1:
            (d / "untrusted.pem").write_bytes(_pem(case.chain[1:]))
            cmd += ["-untrusted", str(d / "untrusted.pem")]
        if case.hostname:
            cmd += ["-verify_hostname", case.hostname]
        if case.eku in _OPENSSL_PURPOSE:
            cmd += ["-purpose", _OPENSSL_PURPOSE[case.eku]]
        if case.crls:
            (d / "crls.pem").write_bytes(
                b"".join(c.public_bytes(serialization.Encoding.PEM) for c in case.crls)
            )
            cmd += ["-crl_check", "-CRLfile", str(d / "crls.pem")]
        cmd.append(str(d / "leaf.pem"))

        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)

    output = (proc.stdout + proc.stderr).replace(str(d) + "/", "")
    if proc.returncode == 0:
        return ValidationResult(True, "OK")
    errors = [line for line in output.splitlines() if line.startswith("error ")]
    return ValidationResult(False, errors[0] if errors else output.strip())


def run_bench(
    cases: Sequence[TrapCase] | None = None, *, with_openssl: bool = True
) -> list[BenchRow]:
    cases = build_cases() if cases is None else cases
    use_openssl = with_openssl and openssl_available()
    return [
        BenchRow(c, run_trustchain(c), run_openssl(c) if use_openssl else None)
        for c in cases
    ]


def _verdict(valid: bool) -> str:
    return "accepté" if valid else "refusé"


def format_report(rows: Sequence[BenchRow]) -> str:
    """Tableau texte : cas, attendu, TrustChain, OpenSSL, puis les motifs."""
    header = f"{'Cas':32s} {'Attendu':9s} {'TrustChain':12s} {'OpenSSL':12s}"
    lines = [header, "-" * len(header)]
    for r in rows:
        tc = _verdict(r.trustchain.valid) + ("" if r.trustchain_ok else " ✗")
        if r.openssl is None:
            ossl = "n/a"
        else:
            ossl = _verdict(r.openssl.valid) + ("" if r.openssl_ok else " ✗")
        lines.append(
            f"{r.case.name:32s} {_verdict(r.case.expected_valid):9s} {tc:12s} {ossl:12s}"
        )

    lines += ["", "Motifs :"]
    for r in rows:
        lines.append(f"- {r.case.name} : {r.case.description}")
        lines.append(f"    TrustChain : {r.trustchain.reason}")
        if r.openssl is not None:
            lines.append(f"    OpenSSL    : {r.openssl.reason}")
        if r.case.openssl_note:
            lines.append(f"    Divergence : {r.case.openssl_note}")

    ok_tc = sum(r.trustchain_ok for r in rows)
    lines += ["", f"TrustChain conforme au verdict attendu : {ok_tc}/{len(rows)}"]
    if rows and rows[0].openssl is not None:
        ok_os = sum(bool(r.openssl_ok) for r in rows)
        lines.append(f"OpenSSL conforme au verdict attendu    : {ok_os}/{len(rows)}")
    return "\n".join(lines)
