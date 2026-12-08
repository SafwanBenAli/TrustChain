"""Tests de trustchain.tls : serveur HTTPS local."""

import http.client
import ssl

import pytest

from trustchain import pki, tls
from trustchain.crl import create_crl, save_crl


@pytest.fixture(scope="module")
def h():
    return pki.build_hierarchy()


@pytest.fixture(scope="module")
def d(h, tmp_path_factory):
    """Dossier PKI comme celui de scripts/gen_pki.py, avec une CRL vide."""
    out = tmp_path_factory.mktemp("pki")
    pki.save_hierarchy(h, out)
    save_crl(create_crl(h.intermediate), out / "intermediate.crl")
    return out


@pytest.fixture(scope="module")
def autre(tmp_path_factory):
    """Une seconde PKI, inconnue de la première."""
    out = tmp_path_factory.mktemp("autre")
    pki.save_hierarchy(pki.build_hierarchy(), out)
    return out


def get(port, ctx, host="localhost"):
    conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=5)
    try:
        conn.connect()
        version = conn.sock.version()
        conn.request("GET", "/")
        resp = conn.getresponse()
        return resp.status, resp.read().decode(), version
    finally:
        conn.close()


def serve(d):
    return tls.make_https_server(tls.server_context(d / "server-chain.pem", d / "server.key"), port=0)


# --- contextes ------------------------------------------------------------------


def test_contexte_serveur_tls13(d):
    ctx = tls.server_context(d / "server-chain.pem", d / "server.key")
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3
    assert ctx.verify_mode == ssl.CERT_NONE


def test_contexte_client_verifie_le_nom(d):
    ctx = tls.client_context(d / "root.crt")
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname


# --- HTTPS simple ---------------------------------------------------------------


def test_https_racine_de_confiance(d):
    with tls.running_server(serve(d)) as port:
        status, body, version = get(port, tls.client_context(d / "root.crt"))
    assert status == 200
    assert "Bonjour" in body
    assert version == "TLSv1.3"


def test_https_mauvais_nom_d_hote(d):
    # le certificat serveur couvre localhost, pas l'adresse IP
    with tls.running_server(serve(d)) as port:
        with pytest.raises(ssl.SSLCertVerificationError):
            get(port, tls.client_context(d / "root.crt"), host="127.0.0.1")


def test_https_racine_inconnue(d, autre):
    with tls.running_server(serve(d)) as port:
        with pytest.raises(ssl.SSLCertVerificationError):
            get(port, tls.client_context(autre / "root.crt"))
