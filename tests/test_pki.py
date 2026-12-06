"""Tests de trustchain.pki : hiérarchie de certificats."""

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from trustchain import pki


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
