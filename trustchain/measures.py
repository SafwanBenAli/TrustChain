"""Mesures du projet TrustChain.

Toutes les fonctions renvoient des données (listes de tuples), sans rien
afficher. Les temps sont des médianes sur `repetitions` exécutions, en
millisecondes.
"""

from __future__ import annotations

import http.client
import statistics
import time
from pathlib import Path
from typing import Callable

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

from trustchain import pki, tls
from trustchain.crl import create_crl, save_crl
from trustchain.validator import validate_chain

DER = serialization.Encoding.DER


def _median_ms(fn: Callable[[], object], repetitions: int) -> float:
    durations = []
    for _ in range(repetitions):
        start = time.perf_counter()
        fn()
        durations.append((time.perf_counter() - start) * 1000)
    return statistics.median(durations)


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


# --- Temps --------------------------------------------------------------------------


def timings(h: pki.Hierarchy, repetitions: int = 200) -> list[tuple[str, float]]:
    """Médianes en millisecondes des opérations principales."""
    chain = [h.server.cert, h.intermediate.cert]
    roots = [h.root.cert]
    crl = create_crl(h.intermediate)

    def issue():
        pki.create_server_cert(h.intermediate, ["mesure.local"])

    def validate():
        validate_chain(chain, roots, expected_hostname="localhost",
                       required_eku=ExtendedKeyUsageOID.SERVER_AUTH)

    def validate_crl():
        validate_chain(chain, roots, expected_hostname="localhost",
                       required_eku=ExtendedKeyUsageOID.SERVER_AUTH, crls=[crl])

    return [
        ("Génération d'une clé ECDSA P-256", _median_ms(pki.generate_key, repetitions)),
        ("Émission d'un certificat serveur (clé comprise)", _median_ms(issue, repetitions)),
        ("Hiérarchie complète (4 certificats)", _median_ms(pki.build_hierarchy, max(1, repetitions // 10))),
        ("Validation de la chaîne serveur", _median_ms(validate, repetitions)),
        ("Validation de la chaîne serveur avec CRL", _median_ms(validate_crl, repetitions)),
    ]


# --- Révocation ---------------------------------------------------------------------


def crl_scaling(
    h: pki.Hierarchy, entries: tuple[int, ...] = (0, 10, 100, 1000, 10000), repetitions: int = 50
) -> list[tuple[int, int, float]]:
    """(nombre d'entrées, taille DER de la CRL, temps de validation avec cette CRL)."""
    chain = [h.server.cert, h.intermediate.cert]
    roots = [h.root.cert]
    rows = []
    for n in entries:
        crl = create_crl(h.intermediate, [x509.random_serial_number() for _ in range(n)])

        def validate(crl=crl):
            validate_chain(chain, roots, expected_hostname="localhost", crls=[crl])

        rows.append((n, len(crl.public_bytes(DER)), _median_ms(validate, repetitions)))
    return rows


# --- TLS ----------------------------------------------------------------------------


def tls_requests(h: pki.Hierarchy, directory: Path, repetitions: int = 50) -> list[tuple[str, float]]:
    """Temps médian d'une requête HTTPS complète (handshake TLS 1.3 + GET), sans puis avec mTLS."""
    pki.save_hierarchy(h, directory)
    save_crl(create_crl(h.intermediate), directory / "intermediate.crl")
    d = directory
    rows = []
    for label, server_kw, client_kw in (
        ("Requête HTTPS (serveur authentifié)", {}, {}),
        ("Requête HTTPS + authentification mutuelle + CRL",
         {"client_ca": d / "root.crt", "crl": d / "intermediate.crl"},
         {"cert": d / "client-chain.pem", "key": d / "client.key"}),
    ):
        ctx = tls.server_context(d / "server-chain.pem", d / "server.key", **server_kw)
        client = tls.client_context(d / "root.crt", **client_kw)
        with tls.running_server(tls.make_https_server(ctx, port=0)) as port:

            def request():
                conn = http.client.HTTPSConnection("localhost", port, context=client, timeout=5)
                try:
                    conn.request("GET", "/")
                    conn.getresponse().read()
                finally:
                    conn.close()

            rows.append((label, _median_ms(request, repetitions)))
    return rows
