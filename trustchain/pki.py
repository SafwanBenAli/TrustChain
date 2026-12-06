"""Construction de la hiérarchie de certificats X.509.

Primitive : ECDSA P-256 avec SHA-256 (signatures courtes, standard dans TLS).
"""

from __future__ import annotations

from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

@dataclass
class Identity:
    """Un certificat et sa clé privée."""

    cert: x509.Certificate
    key: ec.EllipticCurvePrivateKey


def generate_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())
