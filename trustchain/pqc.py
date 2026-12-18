"""Chaîne de certificats post-quantique ML-DSA et comparaison des tailles.

ML-DSA (FIPS 204, ex-Dilithium) est une signature fondée sur les réseaux
euclidiens, résistante à un ordinateur quantique. Les OID et l'encodage dans
X.509 suivent la RFC 9881. On construit la même hiérarchie que pour ECDSA
(racine, intermédiaire, serveur) avec chaque jeu de paramètres, on la fait
valider par TrustChain et par `openssl verify`, puis on compare les tailles.

Ce qui compte en TLS, c'est ce qui passe sur le réseau à chaque connexion :
la chaîne envoyée par le serveur (certificat serveur + intermédiaire ; la
racine est déjà chez le client), plus la signature du handshake
(CertificateVerify), soit 2 clés publiques et 3 signatures.
"""

from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID

from trustchain import pki
from trustchain.testbench import TrapCase, openssl_available, run_openssl
from trustchain.validator import ValidationResult, validate_chain

ALGORITHMS = ("ecdsa-p256", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87")
HOSTNAME = "localhost"

# Niveau de sécurité NIST : 1 ≈ AES-128, 3 ≈ AES-192, 5 ≈ AES-256
NIST_LEVEL = {"ecdsa-p256": "1 (classique)", "ml-dsa-44": "2", "ml-dsa-65": "3", "ml-dsa-87": "5"}


@dataclass(frozen=True)
class SizeReport:
    algorithm: str
    public_key: int        # clé publique brute, en octets
    signature: int         # une signature, en octets
    root: int              # certificats DER, en octets
    intermediate: int
    server: int
    sign_ms: float         # temps moyen d'une signature
    validate_ms: float     # temps moyen d'une validation de chaîne TrustChain
    trustchain: ValidationResult
    openssl: ValidationResult | None

    @property
    def tls_chain(self) -> int:
        """Chaîne envoyée pendant le handshake : serveur + intermédiaire."""
        return self.server + self.intermediate

    @property
    def tls_auth(self) -> int:
        """Octets d'authentification par handshake : chaîne + CertificateVerify."""
        return self.tls_chain + self.signature


def _der(cert) -> int:
    return len(cert.public_bytes(serialization.Encoding.DER))


def _raw_public_key(key) -> int:
    pub = key.public_key()
    try:
        return len(pub.public_bytes_raw())
    except AttributeError:  # ECDSA : point non compressé 0x04 || X || Y
        return len(
            pub.public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
            )
        )


def _sign(key, data: bytes) -> bytes:
    sig_hash = pki.signature_hash(key)
    if sig_hash is None:
        return key.sign(data)
    return key.sign(data, ec.ECDSA(sig_hash))


def _mean_ms(fn, runs: int) -> float:
    start = time.perf_counter()
    for _ in range(runs):
        fn()
    return (time.perf_counter() - start) * 1000 / runs


def openssl_supports(algorithm: str) -> bool:
    """Vrai si l'openssl installé connaît `algorithm` (ML-DSA : OpenSSL 3.5 ou plus)."""
    if algorithm.startswith("ecdsa"):
        return True
    r = subprocess.run(["openssl", "list", "-signature-algorithms"],
                       capture_output=True, text=True)
    return algorithm.lower() in r.stdout.lower()


def measure(algorithm: str, *, runs: int = 20, with_openssl: bool = True) -> SizeReport:
    """Construit une hiérarchie `algorithm`, la valide et mesure ses tailles."""
    h = pki.build_hierarchy([HOSTNAME], algorithm=algorithm)
    chain = [h.server.cert, h.intermediate.cert]

    def validate() -> ValidationResult:
        return validate_chain(
            chain, [h.root.cert],
            expected_hostname=HOSTNAME, required_eku=ExtendedKeyUsageOID.SERVER_AUTH,
        )

    message = b"TrustChain CertificateVerify" * 4
    openssl = None
    if with_openssl and openssl_available() and openssl_supports(algorithm):
        openssl = run_openssl(TrapCase(
            algorithm, "chaîne complète", chain, [h.root.cert], True,
            hostname=HOSTNAME, eku=ExtendedKeyUsageOID.SERVER_AUTH,
        ))

    return SizeReport(
        algorithm=algorithm,
        public_key=_raw_public_key(h.server.key),
        signature=len(_sign(h.server.key, message)),
        root=_der(h.root.cert),
        intermediate=_der(h.intermediate.cert),
        server=_der(h.server.cert),
        sign_ms=_mean_ms(lambda: _sign(h.server.key, message), runs),
        validate_ms=_mean_ms(validate, runs),
        trustchain=validate(),
        openssl=openssl,
    )


def compare(algorithms=ALGORITHMS, **kw) -> list[SizeReport]:
    return [measure(a, **kw) for a in algorithms]


def _verdict(res: ValidationResult | None) -> str:
    if res is None:
        return "non testé"
    return "acceptée" if res.valid else "REFUSÉE"


def format_report(reports: list[SizeReport]) -> str:
    base = reports[0]
    lines = [
        f"{'Algorithme':12s} {'NIST':>13s} {'clé pub.':>9s} {'signature':>9s} "
        f"{'racine':>7s} {'interm.':>7s} {'serveur':>7s} {'chaîne TLS':>10s} "
        f"{'auth TLS':>9s} {'× ECDSA':>7s}",
        "-" * 100,
    ]
    for r in reports:
        lines.append(
            f"{r.algorithm:12s} {NIST_LEVEL.get(r.algorithm, '?'):>13s} "
            f"{r.public_key:>9d} {r.signature:>9d} {r.root:>7d} {r.intermediate:>7d} "
            f"{r.server:>7d} {r.tls_chain:>10d} {r.tls_auth:>9d} "
            f"{r.tls_auth / base.tls_auth:>6.1f}×"
        )
    lines += [
        "",
        "Tailles en octets. Chaîne TLS = serveur + intermédiaire (DER) ;",
        "auth TLS = chaîne TLS + signature CertificateVerify.",
        "",
        f"{'Algorithme':12s} {'signature':>10s} {'validation':>11s}  "
        f"{'TrustChain':10s}  openssl verify",
    ]
    for r in reports:
        lines.append(
            f"{r.algorithm:12s} {r.sign_ms:>8.2f}ms {r.validate_ms:>9.2f}ms  "
            f"{_verdict(r.trustchain):10s}  {_verdict(r.openssl)}"
        )
    return "\n".join(lines)
