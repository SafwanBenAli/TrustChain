"""Tests de trustchain.testbench : banc de certificats piégés et openssl verify."""

import pytest

from trustchain import pki
from trustchain.testbench import (
    build_cases,
    format_report,
    openssl_available,
    run_bench,
    run_openssl,
    run_trustchain,
)

CASES = build_cases(pki.build_hierarchy())
IDS = [c.name for c in CASES]

needs_openssl = pytest.mark.skipif(not openssl_available(), reason="openssl absent")


def test_au_moins_dix_certificats_pieges():
    pieges = [c for c in CASES if not c.expected_valid]
    assert len(pieges) >= 10
    assert len(set(IDS)) == len(IDS)


def test_cas_exiges_par_le_sujet_presents():
    for name in ("expire", "mauvais_nom", "signature_invalide", "revoque",
                 "feuille_comme_autorite"):
        assert name in IDS


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_verdict_trustchain(case):
    res = run_trustchain(case)
    assert res.valid == case.expected_valid, res.reason


@needs_openssl
@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_verdict_openssl(case):
    res = run_openssl(case)
    if case.openssl_note:
        # Divergence documentée : OpenSSL donne le verdict inverse
        assert res.valid != case.expected_valid, res.reason
    else:
        assert res.valid == case.expected_valid, res.reason


def test_rapport_sans_openssl():
    rows = run_bench(CASES, with_openssl=False)
    assert all(r.openssl is None for r in rows)
    assert all(r.trustchain_ok for r in rows)
    report = format_report(rows)
    assert f"{len(CASES)}/{len(CASES)}" in report
    assert "OpenSSL conforme" not in report


@needs_openssl
def test_rapport_avec_openssl():
    report = format_report(run_bench(CASES))
    assert "OpenSSL conforme au verdict attendu" in report
    assert "Divergence" in report
