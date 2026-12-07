"""Tests de trustchain.crl : révocation par CRL publiée par l'intermédiaire."""

import datetime as dt

import pytest
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

from trustchain import pki
from trustchain.crl import (
    check_revocation,
    create_crl,
    load_crl,
    revoke,
    save_crl,
)
from trustchain.validator import validate_chain


@pytest.fixture(scope="module")
def h():
    return pki.build_hierarchy()


def _valider(h, leaf, crls, **kw):
    return validate_chain(
        [leaf, h.intermediate.cert],
        [h.root.cert],
        crls=crls,
        **kw,
    )


# --- Construction de la CRL ---------------------------------------------------


def test_crl_signee_par_intermediaire(h):
    crl = create_crl(h.intermediate)
    assert crl.issuer == h.intermediate.cert.subject
    assert crl.is_signature_valid(h.intermediate.key.public_key())
    assert not crl.is_signature_valid(h.root.key.public_key())


def test_crl_extensions_et_validite(h):
    crl = create_crl(h.intermediate, [h.server.cert], crl_number=4)
    assert crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number == 4
    crl.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
    assert crl.next_update_utc > crl.last_update_utc
    entry = crl.get_revoked_certificate_by_serial_number(h.server.cert.serial_number)
    assert entry is not None
    reason = entry.extensions.get_extension_for_class(x509.CRLReason).value.reason
    assert reason == x509.ReasonFlags.key_compromise


def test_revoke_conserve_entrees_et_incremente_numero(h):
    crl = create_crl(h.intermediate, [h.client.cert])
    crl2 = revoke(crl, h.intermediate, h.server.cert)
    assert len(crl2) == 2
    assert crl2.get_revoked_certificate_by_serial_number(h.client.cert.serial_number)
    assert crl2.get_revoked_certificate_by_serial_number(h.server.cert.serial_number)
    assert crl2.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number == 2


def test_sauvegarde_et_chargement_pem(h, tmp_path):
    crl = create_crl(h.intermediate, [h.server.cert])
    save_crl(crl, tmp_path / "intermediate.crl")
    assert (tmp_path / "intermediate.crl").read_bytes().startswith(b"-----BEGIN X509 CRL-----")
    assert load_crl(tmp_path / "intermediate.crl") == crl


# --- Intégration au validateur --------------------------------------------------


def test_certificat_non_revoque_accepte(h):
    crl = create_crl(h.intermediate, [h.client.cert])
    res = _valider(
        h, h.server.cert, [crl],
        expected_hostname="localhost",
        required_eku=ExtendedKeyUsageOID.SERVER_AUTH,
    )
    assert res.valid, res.reason


def test_certificat_revoque_refuse(h):
    crl = create_crl(h.intermediate, [h.server.cert])
    res = _valider(h, h.server.cert, [crl], expected_hostname="localhost")
    assert not res.valid
    assert "révoqué" in res.reason


def test_revocation_apres_coup(h):
    crl = create_crl(h.intermediate)
    assert _valider(h, h.client.cert, [crl]).valid
    crl = revoke(crl, h.intermediate, h.client.cert)
    assert not _valider(h, h.client.cert, [crl]).valid


def test_crl_a_signature_invalide_refusee(h):
    fausse = create_crl(h.intermediate, signing_key=pki.generate_key())
    res = _valider(h, h.server.cert, [fausse])
    assert not res.valid
    assert "Signature de CRL invalide" in res.reason


def test_crl_perimee_refusee(h):
    now = dt.datetime.now(dt.timezone.utc)
    vieille = create_crl(
        h.intermediate,
        last_update=now - dt.timedelta(days=30),
        next_update=now - dt.timedelta(days=23),
    )
    res = _valider(h, h.server.cert, [vieille])
    assert not res.valid
    assert "périmée" in res.reason


def test_crl_d_un_autre_emetteur_ignoree(h):
    # Une autre autorité ne peut pas révoquer un certificat qu'elle n'a pas émis.
    autre = pki.create_intermediate_ca(h.root, cn="Autre CA")
    crl = create_crl(autre, [h.server.cert])
    assert _valider(h, h.server.cert, [crl]).valid


def test_crl_obligatoire_absente(h):
    res = _valider(h, h.server.cert, [], require_crl=True)
    assert not res.valid
    assert "Aucune CRL" in res.reason


def test_emetteur_sans_crl_sign_refuse(h):
    key = pki.generate_key()
    cert = pki.issue_certificate(
        pki.make_name("CA sans cRLSign"), key, h.root,
        is_ca=True, path_length=0, key_usage={"key_cert_sign": True},
    )
    ca = pki.Identity(cert, key)
    leaf = pki.create_client_cert(ca, "x@trustchain.local")
    with pytest.raises(ValueError, match="cRLSign"):
        check_revocation(leaf.cert, ca.cert, [create_crl(ca)])


def test_sans_crls_comportement_inchange(h):
    # crls=None : pas de contrôle de révocation (rétrocompatible)
    assert validate_chain([h.server.cert, h.intermediate.cert], [h.root.cert]).valid
