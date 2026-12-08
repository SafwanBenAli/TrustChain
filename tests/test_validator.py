"""Tests de trustchain.validator : validation de chaîne X.509."""

import datetime as dt

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ed25519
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


def _extension_inconnue(critique):
    oid = x509.ObjectIdentifier("1.3.6.1.4.1.55555.1")
    return [(x509.UnrecognizedExtension(oid, b"\x05\x00"), critique)]


def test_rejet_extension_critique_inconnue(h):
    leaf = pki.issue_certificate(
        pki.make_name("ext.local"), pki.generate_key(), h.intermediate,
        san_dns=["ext.local"], extended_key_usage=[ExtendedKeyUsageOID.SERVER_AUTH],
        extra_extensions=_extension_inconnue(True),
    )
    res = validate_chain([leaf, h.intermediate.cert], [h.root.cert], expected_hostname="ext.local")
    assert not res.valid
    assert "Extension critique non prise en charge" in res.reason


def test_extension_non_critique_inconnue_ignoree(h):
    leaf = pki.issue_certificate(
        pki.make_name("ext.local"), pki.generate_key(), h.intermediate,
        san_dns=["ext.local"], extended_key_usage=[ExtendedKeyUsageOID.SERVER_AUTH],
        extra_extensions=_extension_inconnue(False),
    )
    res = validate_chain([leaf, h.intermediate.cert], [h.root.cert], expected_hostname="ext.local")
    assert res.valid, res.reason


def test_rejet_feuille_sans_digital_signature(h):
    leaf = pki.issue_certificate(
        pki.make_name("ku.local"), pki.generate_key(), h.intermediate,
        san_dns=["ku.local"], extended_key_usage=[ExtendedKeyUsageOID.SERVER_AUTH],
        key_usage={"content_commitment": True},
    )
    res = validate_chain([leaf, h.intermediate.cert], [h.root.cert], expected_hostname="ku.local")
    assert not res.valid
    assert "digitalSignature" in res.reason


def test_rejet_algorithme_non_ecdsa():
    """Chaîne Ed25519 complète et correcte : refusée car hors politique (ECDSA seul)."""
    key = ed25519.Ed25519PrivateKey.generate()
    name = pki.make_name("Racine Ed25519")
    now = dt.datetime.now(dt.timezone.utc)
    root = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .sign(key, None)
    )
    leaf_key = ed25519.Ed25519PrivateKey.generate()
    leaf = (
        x509.CertificateBuilder()
        .subject_name(pki.make_name("ed.local")).issuer_name(name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("ed.local")]), critical=False)
        .sign(key, None)
    )
    res = validate_chain([leaf], [root], expected_hostname="ed.local")
    assert not res.valid
    assert "non supporté" in res.reason
