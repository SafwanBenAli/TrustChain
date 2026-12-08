"""Usage réel de la PKI : contextes TLS du serveur HTTPS local.

Le module `ssl` de Python (OpenSSL) fait le handshake TLS avec les
certificats de la hiérarchie :

- le serveur présente sa chaîne (certificat serveur + intermédiaire) ;
- le client fait confiance à la seule racine TrustChain et vérifie le nom
  d'hôte.

TLS 1.3 est imposé des deux côtés.
"""

from __future__ import annotations

import ssl
from pathlib import Path


def server_context(cert_chain: Path, key: Path) -> ssl.SSLContext:
    """Contexte TLS serveur : présente la chaîne serveur, TLS 1.3 minimum."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=str(cert_chain), keyfile=str(key))
    return ctx


def client_context(ca: Path) -> ssl.SSLContext:
    """Contexte TLS client : fait confiance à `ca` seule et vérifie le nom d'hôte."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # CERT_REQUIRED + check_hostname
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=str(ca))
    return ctx
