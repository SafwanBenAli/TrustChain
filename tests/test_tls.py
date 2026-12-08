"""Tests de trustchain.tls : serveur HTTPS local et authentification mutuelle."""

import http.client
import ssl

import pytest

from trustchain import pki, tls
from trustchain.crl import create_crl, revoke, save_crl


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


def serve(d, **kw):
    return tls.make_https_server(tls.server_context(d / "server-chain.pem", d / "server.key", **kw), port=0)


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
    assert "Client anonyme" in body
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


# --- authentification mutuelle -------------------------------------------------


def client_ctx(d, who="client", ca_dir=None):
    return tls.client_context(
        (ca_dir or d) / "root.crt", cert=d / f"{who}-chain.pem", key=d / f"{who}.key"
    )


def test_mtls_exige_un_certificat_client(d):
    ctx = tls.server_context(d / "server-chain.pem", d / "server.key", client_ca=d / "root.crt")
    assert ctx.verify_mode == ssl.CERT_REQUIRED


def test_mtls_client_authentifie(d):
    with tls.running_server(serve(d, client_ca=d / "root.crt")) as port:
        status, body, _ = get(port, client_ctx(d))
    assert status == 200
    assert "Client authentifié : client@trustchain.local" in body


def test_mtls_client_sans_certificat_refuse(d):
    with tls.running_server(serve(d, client_ca=d / "root.crt")) as port:
        with pytest.raises(OSError):  # ssl.SSLError ou connexion coupée
            get(port, tls.client_context(d / "root.crt"))


def test_mtls_client_d_une_autre_pki_refuse(d, autre):
    with tls.running_server(serve(d, client_ca=d / "root.crt")) as port:
        with pytest.raises(OSError):
            get(port, client_ctx(autre, ca_dir=d))


def test_mtls_certificat_serveur_refuse_comme_client(d):
    # EKU serverAuth seulement : OpenSSL refuse l'usage client
    with tls.running_server(serve(d, client_ca=d / "root.crt")) as port:
        with pytest.raises(OSError):
            get(port, client_ctx(d, who="server"))


# --- révocation -------------------------------------------------------------------


def test_crl_sans_mtls_refusee(d):
    with pytest.raises(ValueError):
        tls.server_context(d / "server-chain.pem", d / "server.key", crl=d / "intermediate.crl")


def test_crl_client_non_revoque_accepte(d):
    with tls.running_server(
        serve(d, client_ca=d / "root.crt", crl=d / "intermediate.crl")
    ) as port:
        status, _, _ = get(port, client_ctx(d))
    assert status == 200


def test_crl_client_revoque_refuse(h, d, tmp_path):
    crl = revoke(create_crl(h.intermediate), h.intermediate, h.client.cert)
    save_crl(crl, tmp_path / "revoked.crl")
    with tls.running_server(
        serve(d, client_ca=d / "root.crt", crl=tmp_path / "revoked.crl")
    ) as port:
        with pytest.raises(OSError):
            get(port, client_ctx(d))


# --- revalidation par TrustChain -----------------------------------------------


def test_trustchain_revalide_le_client(d):
    server = serve(d, client_ca=d / "root.crt")
    server.client_check = tls.client_check_from_dir(d)
    with tls.running_server(server) as port:
        status, body, _ = get(port, client_ctx(d))
    assert status == 200
    assert "Validateur TrustChain : OK" in body


def test_trustchain_refuse_un_client_revoque_qu_openssl_laisse_passer(h, d):
    # OpenSSL n'a pas la CRL ; TrustChain l'a et refuse le client (403)
    server = serve(d, client_ca=d / "root.crt")
    check = tls.client_check_from_dir(d)
    check.crls = [revoke(create_crl(h.intermediate), h.intermediate, h.client.cert)]
    server.client_check = check
    with tls.running_server(server) as port:
        status, body, _ = get(port, client_ctx(d))
    assert status == 403
    assert "Validateur TrustChain : REFUS" in body and "révoqué" in body
