"""Tests de trustchain.pki : hiérarchie de certificats."""

import datetime as dt
import os
import shutil
import subprocess

import pytest
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from trustchain import pki


def verify_sig(cert, issuer_cert):
    """Lève InvalidSignature si `cert` n'est pas signé par `issuer_cert`."""
    issuer_cert.public_key().verify(
        cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256())
    )


def ext(cert, cls):
    return cert.extensions.get_extension_for_class(cls)


# --- clés ---------------------------------------------------------------------


def test_generate_key_p256():
    key = pki.generate_key()
    assert isinstance(key.curve, ec.SECP256R1)


def test_generate_key_cles_differentes():
    a, b = pki.generate_key(), pki.generate_key()
    assert a.private_numbers().private_value != b.private_numbers().private_value

# --- noms X.509 ---------------------------------------------------------------


def test_make_name_attributs():
    name = pki.make_name("srv.example", org="ACME")
    get = lambda oid: name.get_attributes_for_oid(oid)[0].value
    assert get(NameOID.COMMON_NAME) == "srv.example"
    assert get(NameOID.ORGANIZATION_NAME) == "ACME"
    assert get(NameOID.COUNTRY_NAME) == "FR"


def test_make_name_organisation_par_defaut():
    name = pki.make_name("x")
    assert name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[0].value == "TrustChain"

# --- émission de certificats --------------------------------------------------


@pytest.fixture
def ca():
    key = pki.generate_key()
    cert = pki.issue_certificate(pki.make_name("Test CA"), key, None)
    return pki.Identity(cert, key)


def test_auto_signe(ca):
    assert ca.cert.subject == ca.cert.issuer
    verify_sig(ca.cert, ca.cert)


def test_signe_par_l_emetteur(ca):
    key = pki.generate_key()
    cert = pki.issue_certificate(pki.make_name("feuille"), key, ca)
    assert cert.issuer == ca.cert.subject
    verify_sig(cert, ca.cert)


def test_identifiants_de_cle(ca):
    key = pki.generate_key()
    cert = pki.issue_certificate(pki.make_name("feuille"), key, ca)
    aki = ext(cert, x509.AuthorityKeyIdentifier).value.key_identifier
    ski_ca = ext(ca.cert, x509.SubjectKeyIdentifier).value.digest
    assert aki == ski_ca


def test_duree_de_validite_par_defaut(ca):
    duree = ca.cert.not_valid_after_utc - ca.cert.not_valid_before_utc
    assert duree == dt.timedelta(days=pki.LEAF_VALIDITY_DAYS)


def test_dates_imposees(ca):
    debut = dt.datetime(2020, 1, 1, tzinfo=dt.timezone.utc)
    fin = dt.datetime(2021, 1, 1, tzinfo=dt.timezone.utc)
    cert = pki.issue_certificate(
        pki.make_name("expire"), pki.generate_key(), ca, not_before=debut, not_after=fin
    )
    assert cert.not_valid_before_utc == debut
    assert cert.not_valid_after_utc == fin


def test_signing_key_forcee_donne_une_signature_invalide(ca):
    cert = pki.issue_certificate(
        pki.make_name("faux"), pki.generate_key(), ca, signing_key=pki.generate_key()
    )
    with pytest.raises(InvalidSignature):
        verify_sig(cert, ca.cert)

# --- basicConstraints et keyUsage --------------------------------------------


def test_autorite_basic_constraints_et_key_usage():
    key = pki.generate_key()
    cert = pki.issue_certificate(pki.make_name("CA"), key, None, is_ca=True, path_length=2)
    bc = ext(cert, x509.BasicConstraints)
    assert bc.critical and bc.value.ca and bc.value.path_length == 2
    ku = ext(cert, x509.KeyUsage).value
    assert ku.key_cert_sign and ku.crl_sign and not ku.digital_signature


def test_feuille_basic_constraints_et_key_usage(ca):
    cert = pki.issue_certificate(pki.make_name("f"), pki.generate_key(), ca)
    bc = ext(cert, x509.BasicConstraints).value
    assert not bc.ca and bc.path_length is None
    ku = ext(cert, x509.KeyUsage).value
    assert ku.digital_signature and not ku.key_cert_sign


def test_key_usage_personnalise(ca):
    cert = pki.issue_certificate(
        pki.make_name("f"), pki.generate_key(), ca, key_usage={"key_cert_sign": True}
    )
    assert ext(cert, x509.KeyUsage).value.key_cert_sign


def test_sans_basic_constraints(ca):
    cert = pki.issue_certificate(
        pki.make_name("f"), pki.generate_key(), ca, include_basic_constraints=False
    )
    with pytest.raises(x509.ExtensionNotFound):
        ext(cert, x509.BasicConstraints)

# --- extendedKeyUsage et subjectAltName --------------------------------------


def test_extended_key_usage(ca):
    cert = pki.issue_certificate(
        pki.make_name("f"), pki.generate_key(), ca,
        extended_key_usage=[ExtendedKeyUsageOID.SERVER_AUTH],
    )
    assert ExtendedKeyUsageOID.SERVER_AUTH in ext(cert, x509.ExtendedKeyUsage).value


def test_subject_alt_name(ca):
    cert = pki.issue_certificate(
        pki.make_name("f"), pki.generate_key(), ca, san_dns=["a.example", "b.example"]
    )
    noms = ext(cert, x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    assert noms == ["a.example", "b.example"]


def test_pas_d_eku_ni_de_san_par_defaut(ca):
    cert = pki.issue_certificate(pki.make_name("f"), pki.generate_key(), ca)
    for cls in (x509.ExtendedKeyUsage, x509.SubjectAlternativeName):
        with pytest.raises(x509.ExtensionNotFound):
            ext(cert, cls)

def test_extension_supplementaire(ca):
    oid = x509.ObjectIdentifier("1.3.6.1.4.1.55555.1")
    cert = pki.issue_certificate(
        pki.make_name("f"), pki.generate_key(), ca,
        extra_extensions=[(x509.UnrecognizedExtension(oid, b"\x05\x00"), True)],
    )
    e = cert.extensions.get_extension_for_oid(oid)
    assert e.critical and e.value.value == b"\x05\x00"


# --- racine et intermédiaire --------------------------------------------------


@pytest.fixture(scope="module")
def root():
    return pki.create_root_ca()


@pytest.fixture(scope="module")
def inter(root):
    return pki.create_intermediate_ca(root)


def test_racine(root):
    verify_sig(root.cert, root.cert)
    bc = ext(root.cert, x509.BasicConstraints).value
    assert bc.ca and bc.path_length == 1


def test_intermediaire(root, inter):
    verify_sig(inter.cert, root.cert)
    bc = ext(inter.cert, x509.BasicConstraints).value
    assert bc.ca and bc.path_length == 0


def test_intermediaire_expire_avant_la_racine(root, inter):
    assert inter.cert.not_valid_after_utc <= root.cert.not_valid_after_utc

# --- certificats finaux et hiérarchie complète --------------------------------


@pytest.fixture(scope="module")
def h():
    return pki.build_hierarchy()


def test_feuilles_signees_par_l_intermediaire(h):
    verify_sig(h.server.cert, h.intermediate.cert)
    verify_sig(h.client.cert, h.intermediate.cert)


def test_feuilles_ne_sont_pas_des_autorites(h):
    for ident in (h.server, h.client):
        assert not ext(ident.cert, x509.BasicConstraints).value.ca
        assert not ext(ident.cert, x509.KeyUsage).value.key_cert_sign


def test_certificat_serveur(h):
    noms = ext(h.server.cert, x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    assert "localhost" in noms
    assert ExtendedKeyUsageOID.SERVER_AUTH in ext(h.server.cert, x509.ExtendedKeyUsage).value


def test_certificat_client(h):
    assert ExtendedKeyUsageOID.CLIENT_AUTH in ext(h.client.cert, x509.ExtendedKeyUsage).value


def test_feuilles_expirent_avant_l_intermediaire(h):
    for ident in (h.server, h.client):
        assert ident.cert.not_valid_after_utc <= h.intermediate.cert.not_valid_after_utc

# --- sauvegarde PEM -------------------------------------------------------------


def test_sauvegarde_fichiers(h, tmp_path):
    pki.save_hierarchy(h, tmp_path)
    for f in ["root.crt", "intermediate.crt", "intermediate.key", "server.crt",
              "server.key", "client.crt", "client.key", "server-chain.pem",
              "client-chain.pem",
              "root-offline/root.key"]:
        assert (tmp_path / f).exists(), f
    assert not (tmp_path / "root.key").exists()  # la clé racine reste hors ligne


@pytest.mark.skipif(os.name == "nt", reason="permissions POSIX absentes sous Windows")
def test_cle_privee_lisible_par_le_proprietaire_seul(h, tmp_path):
    pki.save_hierarchy(h, tmp_path)
    assert (tmp_path / "server.key").stat().st_mode & 0o777 == 0o600


def test_chaine_client_feuille_puis_intermediaire(h, tmp_path):
    pki.save_hierarchy(h, tmp_path)
    certs = x509.load_pem_x509_certificates((tmp_path / "client-chain.pem").read_bytes())
    assert certs == [h.client.cert, h.intermediate.cert]


def test_relecture_certificat(h, tmp_path):
    pki.save_hierarchy(h, tmp_path)
    relu = x509.load_pem_x509_certificate((tmp_path / "server.crt").read_bytes())
    assert relu == h.server.cert


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl absent")
def test_openssl_verify_accepte_la_chaine(h, tmp_path):
    pki.save_hierarchy(h, tmp_path)
    for leaf, purpose in (("server.crt", "sslserver"), ("client.crt", "sslclient")):
        r = subprocess.run(
            ["openssl", "verify", "-CAfile", str(tmp_path / "root.crt"),
             "-untrusted", str(tmp_path / "intermediate.crt"),
             "-purpose", purpose, str(tmp_path / leaf)],
            capture_output=True, text=True,
        )
        assert r.returncode == 0, r.stdout + r.stderr
