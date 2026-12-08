"""Usage réel de la PKI : serveur HTTPS local.

Le module `ssl` de Python (OpenSSL) fait le handshake TLS avec les
certificats de la hiérarchie :

- le serveur présente sa chaîne (certificat serveur + intermédiaire) ;
- le client fait confiance à la seule racine TrustChain et vérifie le nom
  d'hôte.

TLS 1.3 est imposé des deux côtés.
"""

from __future__ import annotations

import ssl
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Iterator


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


# --- Serveur HTTPS ------------------------------------------------------------------


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 (nom imposé par http.server)
        body = "Bonjour depuis le serveur TrustChain.\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args) -> None:  # silence dans les tests
        if self.server.verbose:
            super().log_message(format, *args)


def make_https_server(
    ctx: ssl.SSLContext,
    host: str = "localhost",
    port: int = 8443,
    *,
    verbose: bool = False,
) -> ThreadingHTTPServer:
    """Serveur HTTPS (port 0 = port libre choisi par le système)."""
    server = ThreadingHTTPServer((host, port), _Handler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.verbose = verbose
    return server


@contextmanager
def running_server(server: ThreadingHTTPServer) -> Iterator[int]:
    """Lance le serveur dans un thread le temps d'un bloc `with`, rend son port."""
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
