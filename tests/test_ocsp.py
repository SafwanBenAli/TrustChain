"""Tests de trustchain.ocsp."""

import base64
import datetime as dt
import shutil
import subprocess
from urllib.parse import quote
from urllib.request import urlopen

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID

from trustchain import ocsp as tc_ocsp
from trustchain import pki, tls
from trustchain.crl import create_crl, revoke


@pytest.fixture(scope="module")
def h():
    return pki.build_hierarchy()


def test_ocsp_good(h):
    resp = tc_ocsp.build_ocsp_response(h.server.cert, h.intermediate)
    res = tc_ocsp.verify_ocsp_response(resp, h.server.cert, h.intermediate.cert)
    assert res.ok
    assert res.status == ocsp.OCSPCertStatus.GOOD


def test_ocsp_revoked(h):
    now = dt.datetime.now(dt.timezone.utc)
    resp = tc_ocsp.build_ocsp_response(
        h.server.cert,
        h.intermediate,
        cert_status=ocsp.OCSPCertStatus.REVOKED,
        revocation_time=now,
        revocation_reason=x509.ReasonFlags.key_compromise,
    )
    res = tc_ocsp.verify_ocsp_response(resp, h.server.cert, h.intermediate.cert, now=now)
    assert not res.ok
    assert res.status == ocsp.OCSPCertStatus.REVOKED


def test_ocsp_expire(h):
    now = dt.datetime.now(dt.timezone.utc)
    resp = tc_ocsp.build_ocsp_response(
        h.server.cert,
        h.intermediate,
        next_update=now + dt.timedelta(minutes=5),
    )
    res = tc_ocsp.verify_ocsp_response(
        resp, h.server.cert, h.intermediate.cert, now=now + dt.timedelta(hours=1)
    )
    assert not res.ok


def test_ocsp_repondeur_delegue_valide(h):
    resp_key = pki.generate_key()
    resp_cert = pki.issue_certificate(
        pki.make_name("OCSP Responder"),
        resp_key,
        h.intermediate,
        extended_key_usage=[ExtendedKeyUsageOID.OCSP_SIGNING],
    )
    responder = pki.Identity(resp_cert, resp_key)
    resp = tc_ocsp.build_ocsp_response(h.server.cert, h.intermediate, responder=responder)
    res = tc_ocsp.verify_ocsp_response(resp, h.server.cert, h.intermediate.cert)
    assert res.ok



def _reponse_deleguee(h, issuer=None, **dates):
    """Réponse GOOD signée par un répondeur délégué (id-kp-OCSPSigning)."""
    key = pki.generate_key()
    cert = pki.issue_certificate(
        pki.make_name("OCSP Responder"), key, issuer or h.intermediate,
        extended_key_usage=[ExtendedKeyUsageOID.OCSP_SIGNING], **dates,
    )
    return tc_ocsp.build_ocsp_response(
        h.server.cert, h.intermediate, responder=pki.Identity(cert, key)
    )


def test_ocsp_repondeur_delegue_expire(h):
    debut = dt.datetime(2020, 1, 1, tzinfo=dt.timezone.utc)
    resp = _reponse_deleguee(h, not_before=debut, not_after=debut + dt.timedelta(days=1))
    res = tc_ocsp.verify_ocsp_response(resp, h.server.cert, h.intermediate.cert)
    assert not res.ok
    assert "période de validité" in res.reason


def test_ocsp_repondeur_delegue_pas_encore_valide(h):
    debut = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=10)
    resp = _reponse_deleguee(h, not_before=debut, not_after=debut + dt.timedelta(days=1))
    res = tc_ocsp.verify_ocsp_response(resp, h.server.cert, h.intermediate.cert)
    assert not res.ok
    assert "période de validité" in res.reason


def test_ocsp_repondeur_delegue_d_une_autre_autorite(h):
    autre = pki.create_intermediate_ca(pki.create_root_ca("Autre racine"), cn="Autre CA")
    resp = _reponse_deleguee(h, issuer=autre)
    res = tc_ocsp.verify_ocsp_response(resp, h.server.cert, h.intermediate.cert)
    assert not res.ok
    assert "autre autorité" in res.reason

# --- Répondeur OCSP ---------------------------------------------------------------


@pytest.fixture()
def responder(h):
    r = tc_ocsp.OcspResponder(h.intermediate)
    r.register(h.server.cert)
    r.register(h.client.cert)
    return r


@pytest.fixture()
def url(responder):
    with tls.running_server(tc_ocsp.make_ocsp_server(responder)) as port:
        yield f"http://127.0.0.1:{port}/"


def _ask(responder, cert, issuer_cert, algorithm=None):
    req = ocsp.OCSPRequestBuilder().add_certificate(
        cert, issuer_cert, algorithm or hashes.SHA256()
    ).build()
    return ocsp.load_der_ocsp_response(
        responder.respond(req.public_bytes(serialization.Encoding.DER))
    )


def test_repondeur_good(h, url):
    res = tc_ocsp.query_ocsp(url, h.server.cert, h.intermediate.cert)
    assert res.ok, res.reason


def test_repondeur_revoque(h, responder, url):
    responder.revoke(h.client.cert, x509.ReasonFlags.key_compromise)
    res = tc_ocsp.query_ocsp(url, h.client.cert, h.intermediate.cert)
    assert not res.ok
    assert res.status == ocsp.OCSPCertStatus.REVOKED


def test_repondeur_serie_jamais_emise(h, responder):
    inconnu = pki.create_server_cert(h.intermediate, ["inconnu.local"]).cert
    resp = _ask(responder, inconnu, h.intermediate.cert)
    assert resp.certificate_status == ocsp.OCSPCertStatus.UNKNOWN


def test_repondeur_autre_autorite(responder):
    autre = pki.build_hierarchy()
    resp = _ask(responder, autre.server.cert, autre.intermediate.cert)
    assert resp.response_status == ocsp.OCSPResponseStatus.UNAUTHORIZED


def test_repondeur_requete_illisible(responder):
    resp = ocsp.load_der_ocsp_response(responder.respond(b"pas du DER"))
    assert resp.response_status == ocsp.OCSPResponseStatus.MALFORMED_REQUEST


def test_repondeur_sha1_comme_openssl(h, responder):
    """`openssl ocsp` hache l'émetteur en SHA-1 par défaut."""
    resp = _ask(responder, h.server.cert, h.intermediate.cert, hashes.SHA1())
    assert resp.certificate_status == ocsp.OCSPCertStatus.GOOD


def test_repondeur_reprend_la_crl(h, responder):
    crl = revoke(create_crl(h.intermediate), h.intermediate, h.server.cert)
    responder.load_crl(crl)
    resp = _ask(responder, h.server.cert, h.intermediate.cert)
    assert resp.certificate_status == ocsp.OCSPCertStatus.REVOKED


def test_repondeur_refuse_crl_d_une_autre_autorite(responder):
    autre = pki.build_hierarchy()
    with pytest.raises(ValueError):
        responder.load_crl(create_crl(autre.intermediate))


def test_repondeur_delegue(h):
    key = pki.generate_key()
    delegue = pki.Identity(
        pki.issue_certificate(
            pki.make_name("OCSP Responder"), key, h.intermediate,
            extended_key_usage=[ExtendedKeyUsageOID.OCSP_SIGNING],
        ),
        key,
    )
    r = tc_ocsp.OcspResponder(h.intermediate, responder=delegue)
    r.register(h.server.cert)
    with tls.running_server(tc_ocsp.make_ocsp_server(r)) as port:
        res = tc_ocsp.query_ocsp(f"http://127.0.0.1:{port}/", h.server.cert, h.intermediate.cert)
    assert res.ok, res.reason


def test_repondeur_get(h, responder, url):
    req = ocsp.OCSPRequestBuilder().add_certificate(
        h.server.cert, h.intermediate.cert, hashes.SHA256()
    ).build()
    b64 = base64.b64encode(req.public_bytes(serialization.Encoding.DER)).decode()
    with urlopen(url + quote(b64, safe="")) as r:
        resp = ocsp.load_der_ocsp_response(r.read())
    assert resp.certificate_status == ocsp.OCSPCertStatus.GOOD


def test_client_refuse_reponse_rejouee(h, responder, monkeypatch):
    """Une réponse ancienne rejouée (nonce différent) est refusée."""
    ancienne = tc_ocsp.build_ocsp_response(h.server.cert, h.intermediate)
    monkeypatch.setattr(
        responder, "respond", lambda _der: ancienne.public_bytes(serialization.Encoding.DER)
    )
    with tls.running_server(tc_ocsp.make_ocsp_server(responder)) as port:
        res = tc_ocsp.query_ocsp(f"http://127.0.0.1:{port}/", h.server.cert, h.intermediate.cert)
    assert not res.ok
    assert "Nonce" in res.reason


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl absent")
def test_repondeur_avec_openssl_ocsp(h, responder, url, tmp_path):
    responder.revoke(h.client.cert)
    pki.save_hierarchy(h, tmp_path)
    out = {}
    for name in ("server", "client"):
        proc = subprocess.run(
            ["openssl", "ocsp", "-issuer", str(tmp_path / "intermediate.crt"),
             "-cert", str(tmp_path / f"{name}.crt"), "-url", url,
             "-CAfile", str(tmp_path / "root.crt")],
            capture_output=True, text=True, timeout=30,
        )
        assert "Response verify OK" in proc.stderr, proc.stderr
        out[name] = proc.stdout
    assert ": good" in out["server"]
    assert ": revoked" in out["client"]
