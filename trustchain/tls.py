"""Usage réel de la PKI : serveur HTTPS local et authentification mutuelle.

Le module `ssl` de Python (OpenSSL) fait le handshake TLS avec les
certificats de la hiérarchie :

- le serveur présente sa chaîne (certificat serveur + intermédiaire) ;
- le client fait confiance à la seule racine TrustChain et vérifie le nom
  d'hôte ;
- en authentification mutuelle, le serveur exige à son tour un certificat
  client émis sous la même racine, et peut consulter la CRL de
  l'intermédiaire pour refuser un client révoqué ;
- une fois le handshake réussi, le serveur repasse le certificat client au
  validateur TrustChain (réponse 403 en cas de refus) : notre validateur est
  ainsi utilisé en conditions réelles, en plus des contrôles d'OpenSSL.

TLS 1.3 est imposé des deux côtés.
"""

from __future__ import annotations

import ssl
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Iterator

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from trustchain.crl import load_crl
from trustchain.validator import load_pem_certificates, validate_chain


def server_context(
    cert_chain: Path,
    key: Path,
    *,
    client_ca: Path | None = None,
    crl: Path | None = None,
) -> ssl.SSLContext:
    """Contexte TLS serveur.

    `client_ca` active l'authentification mutuelle : le client doit présenter
    un certificat qui remonte à cette racine. `crl` ajoute le contrôle de
    révocation du certificat client.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=str(cert_chain), keyfile=str(key))
    if client_ca is not None:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(client_ca))
        if crl is not None:
            ctx.load_verify_locations(cafile=str(crl))
            ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    elif crl is not None:
        raise ValueError("Une CRL n'a de sens qu'avec l'authentification mutuelle")
    return ctx


def client_context(
    ca: Path,
    *,
    cert: Path | None = None,
    key: Path | None = None,
) -> ssl.SSLContext:
    """Contexte TLS client : fait confiance à `ca` seule et vérifie le nom d'hôte."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # CERT_REQUIRED + check_hostname
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=str(ca))
    if cert is not None:
        ctx.load_cert_chain(certfile=str(cert), keyfile=str(key) if key else None)
    return ctx


# --- Serveur HTTPS ------------------------------------------------------------------


@dataclass
class ClientCheck:
    """Contexte transmis au serveur pour revalider le client avec TrustChain."""

    intermediate: x509.Certificate
    roots: list[x509.Certificate]
    crls: list[x509.CertificateRevocationList]


def _common_name(cert: x509.Certificate) -> str:
    attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attrs[0].value if attrs else cert.subject.rfc4514_string()


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 (nom imposé par http.server)
        status = 200
        lines = ["Bonjour depuis le serveur TrustChain."]
        der = self.connection.getpeercert(binary_form=True)
        if der:
            client = x509.load_der_x509_certificate(der)
            lines.append(f"Client authentifié : {_common_name(client)}")
            check: ClientCheck | None = self.server.client_check
            if check is not None:
                res = validate_chain(
                    [client, check.intermediate],
                    check.roots,
                    required_eku=ExtendedKeyUsageOID.CLIENT_AUTH,
                    crls=check.crls or None,
                )
                lines.append(f"Validateur TrustChain : {'OK' if res.valid else 'REFUS'} ({res.reason})")
                if not res.valid:
                    status = 403
        else:
            lines.append("Client anonyme.")
        body = ("\n".join(lines) + "\n").encode()
        self.send_response(status)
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
    client_check: ClientCheck | None = None,
    verbose: bool = False,
) -> ThreadingHTTPServer:
    """Serveur HTTPS (port 0 = port libre choisi par le système)."""
    server = ThreadingHTTPServer((host, port), _Handler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.client_check = client_check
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


def client_check_from_dir(pki_dir: Path, *, with_crl: bool = True) -> ClientCheck:
    """Construit le contexte de revalidation à partir des fichiers de gen_pki.py."""
    crl_path = pki_dir / "intermediate.crl"
    return ClientCheck(
        intermediate=load_pem_certificates(pki_dir / "intermediate.crt")[0],
        roots=load_pem_certificates(pki_dir / "root.crt"),
        crls=[load_crl(crl_path)] if with_crl and crl_path.exists() else [],
    )
