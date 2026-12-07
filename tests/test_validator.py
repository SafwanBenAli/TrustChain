"""Tests de trustchain.validator : validation de chaîne X.509."""

import datetime as dt

import pytest
from cryptography.x509.oid import ExtendedKeyUsageOID

from trustchain import pki
from trustchain.validator import load_pem_certificates, validate_chain


@pytest.fixture(scope="module")
def h():
    return pki.build_hierarchy()


def test_chaine_serveur_valide(h):
    res = validate_chain(
        [h.server.cert, h.intermediate.cert],
        [h.root.cert],
        expected_hostname="localhost",
        required_eku=ExtendedKeyUsageOID.SERVER_AUTH,
    )
    assert res.valid, res.reason


def test_chaine_client_valide(h):
    res = validate_chain(
        [h.client.cert, h.intermediate.cert],
        [h.root.cert],
        required_eku=ExtendedKeyUsageOID.CLIENT_AUTH,
    )
    assert res.valid, res.reason


def test_chargement_depuis_fichiers_pem(h, tmp_path):
    pki.save_hierarchy(h, tmp_path)
    chain = load_pem_certificates(tmp_path / "server-chain.pem")
    roots = load_pem_certificates(tmp_path / "root.crt")
    res = validate_chain(
        chain,
        roots,
        expected_hostname="trustchain.local",
        required_eku=ExtendedKeyUsageOID.SERVER_AUTH,
    )
    assert res.valid, res.reason


def test_rejet_certificat_expire(h):
    now = dt.datetime.now(dt.timezone.utc)
    expired = pki.issue_certificate(
        pki.make_name("expired.local"),
        pki.generate_key(),
        h.intermediate,
        san_dns=["expired.local"],
        not_before=now - dt.timedelta(days=10),
        not_after=now - dt.timedelta(days=1),
    )
    res = validate_chain([expired, h.intermediate.cert], [h.root.cert], expected_hostname="expired.local")
    assert not res.valid


def test_rejet_mauvais_hostname(h):
    res = validate_chain(
        [h.server.cert, h.intermediate.cert],
        [h.root.cert],
        expected_hostname="banque.example",
    )
    assert not res.valid


def test_rejet_signature_invalide(h):
    forged = pki.issue_certificate(
        pki.make_name("forged.local"),
        pki.generate_key(),
        h.intermediate,
        san_dns=["forged.local"],
        signing_key=pki.generate_key(),
    )
    res = validate_chain([forged, h.intermediate.cert], [h.root.cert], expected_hostname="forged.local")
    assert not res.valid


def test_rejet_feuille_utilisee_comme_autorite(h):
    fake_bank = pki.issue_certificate(
        pki.make_name("banque.example"),
        pki.generate_key(),
        h.server,
        is_ca=False,
        san_dns=["banque.example"],
    )
    res = validate_chain(
        [fake_bank, h.server.cert, h.intermediate.cert],
        [h.root.cert],
        expected_hostname="banque.example",
    )
    assert not res.valid


def test_rejet_depassement_pathlen(h):
    sub_ca_key = pki.generate_key()
    sub_ca_cert = pki.issue_certificate(
        pki.make_name("Sub CA"),
        sub_ca_key,
        h.intermediate,
        is_ca=True,
        path_length=0,
    )
    sub_ca = pki.Identity(sub_ca_cert, sub_ca_key)
    leaf = pki.issue_certificate(
        pki.make_name("deep.local"),
        pki.generate_key(),
        sub_ca,
        san_dns=["deep.local"],
    )
    res = validate_chain(
        [leaf, sub_ca.cert, h.intermediate.cert],
        [h.root.cert],
        expected_hostname="deep.local",
    )
    assert not res.valid
