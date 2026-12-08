"""Tests de trustchain.attack : certificat final utilisé comme autorité."""

import pytest
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

from trustchain import attack, pki
from trustchain.validator import validate_chain


@pytest.fixture(scope="module")
def h():
    return pki.build_hierarchy()


@pytest.fixture(scope="module")
def forged(h):
    return attack.forge_certificate(h.server)


@pytest.fixture(scope="module")
def chain(h, forged):
    return [forged.cert, h.server.cert, h.intermediate.cert]


# --- forge ----------------------------------------------------------------------------


def test_faux_certificat_vise_banque(forged):
    san = forged.cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    assert san.value.get_values_for_type(x509.DNSName) == ["banque.example"]


def test_faux_certificat_signe_par_le_certificat_serveur(h, forged):
    assert forged.cert.issuer == h.server.cert.subject
    forged.cert.verify_directly_issued_by(h.server.cert)  # signature valide


def test_le_signataire_n_est_pas_une_autorite(h):
    bc = h.server.cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert bc.ca is False


def test_trustchain_refuse_la_chaine_forgee(h, chain):
    res = validate_chain(
        chain, [h.root.cert],
        expected_hostname="banque.example",
        required_eku=ExtendedKeyUsageOID.SERVER_AUTH,
    )
    assert not res.valid
    assert "CA=True" in res.reason
