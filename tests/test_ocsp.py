"""Tests de trustchain.ocsp."""

import datetime as dt

import pytest
from cryptography import x509
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID

from trustchain import ocsp as tc_ocsp
from trustchain import pki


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
