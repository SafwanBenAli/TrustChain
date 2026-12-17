"""Tests de la chaîne ML-DSA (trustchain.pqc et prise en charge par pki/validator)."""

import pytest
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, SignatureAlgorithmOID

from trustchain import pki, pqc
from trustchain.crl import create_crl, revoke
from trustchain.validator import validate_chain

MLDSA = ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"]
OID = {
    "ml-dsa-44": SignatureAlgorithmOID.ML_DSA_44,
    "ml-dsa-65": SignatureAlgorithmOID.ML_DSA_65,
    "ml-dsa-87": SignatureAlgorithmOID.ML_DSA_87,
}


@pytest.fixture(scope="module", params=MLDSA)
def hq(request):
    return request.param, pki.build_hierarchy(["pq.local"], algorithm=request.param)


def test_chaine_mldsa_valide(hq):
    alg, h = hq
    assert h.server.cert.signature_algorithm_oid == OID[alg]
    res = validate_chain(
        [h.server.cert, h.intermediate.cert], [h.root.cert],
        expected_hostname="pq.local", required_eku=ExtendedKeyUsageOID.SERVER_AUTH,
    )
    assert res.valid, res.reason


def test_chaine_mldsa_signature_invalide(hq):
    alg, h = hq
    forge = pki.issue_certificate(
        pki.make_name("pq.local"), pki.generate_key(alg), h.intermediate,
        san_dns=["pq.local"], signing_key=pki.generate_key(alg),
    )
    res = validate_chain([forge, h.intermediate.cert], [h.root.cert], expected_hostname="pq.local")
    assert not res.valid
    assert "Signature invalide" in res.reason


def test_chaine_mldsa_revoquee(hq):
    _, h = hq
    crl = revoke(create_crl(h.intermediate), h.intermediate, h.server.cert)
    res = validate_chain([h.server.cert, h.intermediate.cert], [h.root.cert], crls=[crl])
    assert not res.valid
    assert "révoqué" in res.reason


def test_chaine_mixte_ecdsa_vers_mldsa():
    """Racine ML-DSA qui certifie une intermédiaire ECDSA : chaque lien est vérifié
    avec l'algorithme de son émetteur."""
    root = pki.create_root_ca(algorithm="ml-dsa-65")
    inter = pki.create_intermediate_ca(root)
    server = pki.create_server_cert(inter, ["mix.local"])
    res = validate_chain([server.cert, inter.cert], [root.cert], expected_hostname="mix.local")
    assert res.valid, res.reason


def test_algorithme_inconnu():
    with pytest.raises(ValueError):
        pki.generate_key("rsa-512")


def test_comparaison_tailles():
    reports = pqc.compare(runs=1, with_openssl=False)
    by = {r.algorithm: r for r in reports}
    assert all(r.trustchain.valid for r in reports)
    # Tailles fixées par FIPS 204 (clé publique, signature)
    assert (by["ml-dsa-44"].public_key, by["ml-dsa-44"].signature) == (1312, 2420)
    assert (by["ml-dsa-65"].public_key, by["ml-dsa-65"].signature) == (1952, 3309)
    assert (by["ml-dsa-87"].public_key, by["ml-dsa-87"].signature) == (2592, 4627)
    assert by["ecdsa-p256"].public_key == 65
    sizes = [r.tls_auth for r in reports]
    assert sizes == sorted(sizes)
    assert by["ml-dsa-44"].tls_auth > 8 * by["ecdsa-p256"].tls_auth
    assert "ml-dsa-87" in pqc.format_report(reports)


@pytest.mark.skipif(not pqc.openssl_available(), reason="openssl absent")
def test_openssl_valide_aussi_la_chaine_mldsa():
    r = pqc.measure("ml-dsa-65", runs=1)
    if r.openssl is not None and "unsupported" in r.openssl.reason.lower():
        pytest.skip("openssl sans ML-DSA (< 3.5)")
    assert r.openssl is not None and r.openssl.valid, r.openssl


def test_mldsa_oid_incoherent_refuse():
    """Un certificat dont l'OID annonce ML-DSA-44 mais dont l'émetteur a une clé
    ML-DSA-65 est refusé, même si l'on ne peut pas le fabriquer avec une
    signature valide : on vérifie l'OID avant la signature."""
    root65 = pki.create_root_ca(algorithm="ml-dsa-65")
    root44 = pki.create_root_ca(cn=root65.cert.subject.get_attributes_for_oid(
        x509.oid.NameOID.COMMON_NAME)[0].value, algorithm="ml-dsa-44")
    leaf = pki.issue_certificate(
        pki.make_name("oid.local"), pki.generate_key("ml-dsa-44"), root44,
        san_dns=["oid.local"],
    )
    res = validate_chain([leaf], [root65.cert], expected_hostname="oid.local")
    assert not res.valid
    assert "incohérent" in res.reason
