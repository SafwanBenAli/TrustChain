"""Tests de trustchain.attack : certificat final utilisé comme autorité."""

import datetime as dt
import shutil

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


# --- validateur naïf --------------------------------------------------------------


def test_naif_accepte_une_chaine_legitime(h):
    res = attack.naive_validate_chain(
        [h.server.cert, h.intermediate.cert], [h.root.cert], expected_hostname="localhost"
    )
    assert res.valid, res.reason


def test_naif_accepte_la_chaine_forgee(h, chain):
    """La faille : sans contrôle de basicConstraints, la chaîne passe."""
    res = attack.naive_validate_chain(chain, [h.root.cert], expected_hostname="banque.example")
    assert res.valid, res.reason


def test_naif_refuse_une_signature_invalide(h):
    faux = pki.issue_certificate(
        pki.make_name("x"), pki.generate_key(), h.intermediate,
        san_dns=["x"], signing_key=pki.generate_key(),
    )
    res = attack.naive_validate_chain([faux, h.intermediate.cert], [h.root.cert])
    assert not res.valid


def test_naif_refuse_une_racine_inconnue(h):
    autre = pki.build_hierarchy()
    res = attack.naive_validate_chain(
        [h.server.cert, h.intermediate.cert], [autre.root.cert]
    )
    assert not res.valid


def test_naif_refuse_un_certificat_expire(h):
    debut = dt.datetime(2020, 1, 1, tzinfo=dt.timezone.utc)
    vieux = pki.issue_certificate(
        pki.make_name("vieux"), pki.generate_key(), h.intermediate,
        not_before=debut, not_after=debut + dt.timedelta(days=1),
    )
    res = attack.naive_validate_chain([vieux, h.intermediate.cert], [h.root.cert])
    assert not res.valid


def test_naif_refuse_un_mauvais_nom(h):
    res = attack.naive_validate_chain(
        [h.server.cert, h.intermediate.cert], [h.root.cert], expected_hostname="autre.example"
    )
    assert not res.valid


# --- correction minimale ----------------------------------------------------------


def test_correction_basic_constraints_bloque_l_attaque(h, chain):
    res = attack.naive_validate_chain(
        chain, [h.root.cert], expected_hostname="banque.example",
        check_basic_constraints=True,
    )
    assert not res.valid
    assert "CA=False" in res.reason


def test_correction_accepte_toujours_une_chaine_legitime(h):
    res = attack.naive_validate_chain(
        [h.server.cert, h.intermediate.cert], [h.root.cert],
        expected_hostname="localhost", check_basic_constraints=True,
    )
    assert res.valid, res.reason


# --- scénario complet -------------------------------------------------------------


def test_scenario_naif_accepte_trustchain_refuse(h):
    r = attack.run_attack(h, with_openssl=False)
    assert r.naive.valid
    assert not r.naive_fixed.valid
    assert not r.trustchain.valid
    assert r.openssl is None


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl absent")
def test_scenario_openssl_refuse(h):
    r = attack.run_attack(h)
    assert r.openssl is not None and not r.openssl.valid
