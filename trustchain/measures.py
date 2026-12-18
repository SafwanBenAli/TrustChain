"""Mesures du projet TrustChain.

Toutes les fonctions renvoient des données (listes de tuples), sans rien
afficher.
"""

from __future__ import annotations

from cryptography.hazmat.primitives import serialization

from trustchain import pki

DER = serialization.Encoding.DER


# --- Tailles ------------------------------------------------------------------------


def sizes(h: pki.Hierarchy) -> list[tuple[str, int]]:
    """Tailles en octets (encodage DER) des objets de la PKI."""
    spki = h.server.key.public_key().public_bytes(
        DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    rows = [
        ("Clé publique ECDSA P-256 (SubjectPublicKeyInfo)", len(spki)),
        ("Signature ECDSA d'un certificat (DER)", len(h.server.cert.signature)),
    ]
    for name, label in (("root", "racine"), ("intermediate", "intermédiaire"),
                        ("server", "serveur"), ("client", "client")):
        rows.append((f"Certificat {label}", len(getattr(h, name).cert.public_bytes(DER))))
    chain = h.server.cert.public_bytes(DER) + h.intermediate.cert.public_bytes(DER)
    rows.append(("Chaîne envoyée par le serveur (feuille + intermédiaire)", len(chain)))
    return rows
