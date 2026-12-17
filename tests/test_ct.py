"""Tests de trustchain.ct."""

import datetime as dt

import pytest

from trustchain import ct as tc_ct
from trustchain import pki


@pytest.fixture(scope="module")
def h():
    return pki.build_hierarchy()


def test_ct_deux_logs_valides(h):
    k1, k2 = pki.generate_key(), pki.generate_key()
    log1 = tc_ct.CTLog("Log-Alpha", k1.public_key())
    log2 = tc_ct.CTLog("Log-Beta", k2.public_key())
    now = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1)

    scts = [
        tc_ct.sign_sct(log1, k1, h.server.cert, h.intermediate.cert, timestamp=now),
        tc_ct.sign_sct(log2, k2, h.server.cert, h.intermediate.cert, timestamp=now),
    ]
    res = tc_ct.verify_sct_list(
        scts, h.server.cert, h.intermediate.cert, [log1, log2], min_scts=2
    )
    assert res.valid
    assert res.valid_sct_count == 2


def test_ct_log_inconnu_refuse(h):
    k1, k_unknown = pki.generate_key(), pki.generate_key()
    log1 = tc_ct.CTLog("Log-Alpha", k1.public_key())
    unknown_log = tc_ct.CTLog("Log-Inconnu", k_unknown.public_key())
    now = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1)

    sct = tc_ct.sign_sct(unknown_log, k_unknown, h.server.cert, h.intermediate.cert, timestamp=now)
    res = tc_ct.verify_sct_list([sct], h.server.cert, h.intermediate.cert, [log1], min_scts=1)
    assert not res.valid
    assert res.valid_sct_count == 0
