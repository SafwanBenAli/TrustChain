"""Tests de trustchain.tls : serveur HTTPS local."""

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


# --- contextes ------------------------------------------------------------------


def test_contexte_serveur_tls13(d):
    ctx = tls.server_context(d / "server-chain.pem", d / "server.key")
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3
    assert ctx.verify_mode == ssl.CERT_NONE


def test_contexte_client_verifie_le_nom(d):
    ctx = tls.client_context(d / "root.crt")
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
