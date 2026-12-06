"""Tests de trustchain.pki : hiérarchie de certificats."""

from cryptography.hazmat.primitives.asymmetric import ec

from trustchain import pki


# --- clés ---------------------------------------------------------------------


def test_generate_key_p256():
    key = pki.generate_key()
    assert isinstance(key.curve, ec.SECP256R1)


def test_generate_key_cles_differentes():
    a, b = pki.generate_key(), pki.generate_key()
    assert a.private_numbers().private_value != b.private_numbers().private_value
