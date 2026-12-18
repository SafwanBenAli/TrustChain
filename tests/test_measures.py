"""Tests de trustchain.measures."""

import pytest

from trustchain import measures, pki


@pytest.fixture(scope="module")
def h():
    return pki.build_hierarchy()


def test_tailles_ecdsa(h):
    sizes = dict(measures.sizes(h))
    assert sizes["Clé publique ECDSA P-256 (SubjectPublicKeyInfo)"] == 91
    assert 68 <= sizes["Signature ECDSA d'un certificat (DER)"] <= 72
    chain = sizes["Chaîne envoyée par le serveur (feuille + intermédiaire)"]
    assert chain == sizes["Certificat serveur"] + sizes["Certificat intermédiaire"]
