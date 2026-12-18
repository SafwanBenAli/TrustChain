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


def test_temps_positifs(h):
    for label, ms in measures.timings(h, repetitions=3):
        assert ms > 0, label


def test_crl_grossit_avec_les_entrees(h):
    rows = measures.crl_scaling(h, entries=(0, 10, 100), repetitions=2)
    tailles = [size for _, size, _ in rows]
    assert tailles == sorted(tailles) and tailles[0] < tailles[-1]


def test_requetes_https(h, tmp_path):
    rows = measures.tls_requests(h, tmp_path, repetitions=2)
    assert len(rows) == 2 and all(ms > 0 for _, ms in rows)
