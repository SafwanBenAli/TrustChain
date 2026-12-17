"""Tests de trustchain.ct_log : arbre de Merkle, STH et preuves d'inclusion."""

import dataclasses

import pytest

from trustchain import ct, ct_log, pki

# Vecteurs de référence de RFC 6962 (dépôt google/certificate-transparency)
RFC_LEAVES = [
    bytes.fromhex(x)
    for x in ["", "00", "10", "2021", "3031", "40414243",
              "5051525354555657", "606162636465666768696a6b6c6d6e6f"]
]
RFC_ROOT_8 = "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328"


def _leaves(n):
    return [ct_log.leaf_hash(i.to_bytes(2, "big")) for i in range(n)]


def test_racine_vecteur_rfc6962():
    leaves = [ct_log.leaf_hash(d) for d in RFC_LEAVES]
    assert ct_log.merkle_root(leaves).hex() == RFC_ROOT_8


def test_arbre_vide_et_feuille_seule():
    assert ct_log.merkle_root([]).hex() == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    h = ct_log.leaf_hash(b"x")
    assert ct_log.merkle_root([h]) == h
    assert ct_log.inclusion_path(0, [h]) == []
    assert ct_log.verify_inclusion(h, 0, 1, [], h)


def test_feuille_et_noeud_separes():
    """Préfixes 0x00 / 0x01 : un nœud interne ne se fait pas passer pour une feuille."""
    a, b = ct_log.leaf_hash(b"a"), ct_log.leaf_hash(b"b")
    assert ct_log.node_hash(a, b) != ct_log.leaf_hash(a + b)


@pytest.mark.parametrize("n", list(range(1, 34)))
def test_toutes_les_preuves_valides(n):
    leaves = _leaves(n)
    root = ct_log.merkle_root(leaves)
    for m in range(n):
        path = ct_log.inclusion_path(m, leaves)
        assert len(path) <= (n - 1).bit_length()
        assert ct_log.verify_inclusion(leaves[m], m, n, path, root)


@pytest.mark.parametrize("n", [2, 5, 8, 13])
def test_preuves_falsifiees_refusees(n):
    leaves = _leaves(n)
    root = ct_log.merkle_root(leaves)
    for m in range(n):
        path = ct_log.inclusion_path(m, leaves)
        other = (m + 1) % n
        assert not ct_log.verify_inclusion(leaves[other], m, n, path, root)
        assert not ct_log.verify_inclusion(leaves[m], other, n, path, root)
        assert not ct_log.verify_inclusion(leaves[m], m, n, path + [root], root)
        assert not ct_log.verify_inclusion(leaves[m], m, n, path[:-1], root)
        bad = [bytes(32)] + path[1:]
        assert not ct_log.verify_inclusion(leaves[m], m, n, bad, root)
        assert not ct_log.verify_inclusion(leaves[m], n, n, path, root)


# --- Journal complet ----------------------------------------------------------------


@pytest.fixture(scope="module")
def h():
    return pki.build_hierarchy()


@pytest.fixture()
def journal(h):
    log = ct_log.CTLogServer("TrustChain Log")
    autres = [pki.create_server_cert(h.intermediate, [f"site{i}.local"]) for i in range(6)]
    for ident in autres[:3]:
        log.add_chain(ident.cert, h.intermediate.cert)
    sct = log.add_chain(h.server.cert, h.intermediate.cert)
    for ident in autres[3:]:
        log.add_chain(ident.cert, h.intermediate.cert)
    return log, sct


def test_journal_inclusion(h, journal):
    log, sct = journal
    sth = log.get_sth()
    proof = log.get_proof_by_hash(ct_log.certificate_leaf_hash(h.server.cert, sct), sth.tree_size)
    res = ct_log.audit_inclusion(h.server.cert, sct, sth, proof, log.info)
    assert res.valid, res.reason
    assert proof.leaf_index == 3 and sth.tree_size == 7


def test_journal_sct_valide(h, journal):
    log, sct = journal
    res = ct.verify_sct_list([sct], h.server.cert, h.intermediate.cert, [log.info])
    assert res.valid, res.reason


def test_inclusion_dans_un_arbre_plus_ancien(h, journal):
    log, sct = journal
    leaf = ct_log.certificate_leaf_hash(h.server.cert, sct)
    sth = log.get_sth(4)
    proof = log.get_proof_by_hash(leaf, 4)
    assert ct_log.audit_inclusion(h.server.cert, sct, sth, proof, log.info).valid
    with pytest.raises(KeyError):
        log.get_proof_by_hash(leaf, 3)  # pas encore ajouté à cette taille


def test_certificat_absent_du_journal(h, journal):
    log, sct = journal
    sth = log.get_sth()
    proof = log.get_proof_by_hash(ct_log.certificate_leaf_hash(h.server.cert, sct), sth.tree_size)
    # Un faux certificat présenté avec le SCT et la preuve du vrai
    faux = pki.create_server_cert(h.intermediate, ["localhost"]).cert
    res = ct_log.audit_inclusion(faux, sct, sth, proof, log.info)
    assert not res.valid
    assert "absent" in res.reason


def test_sth_falsifiee(h, journal):
    log, sct = journal
    sth = log.get_sth()
    proof = log.get_proof_by_hash(ct_log.certificate_leaf_hash(h.server.cert, sct), sth.tree_size)
    fausse = dataclasses.replace(sth, root_hash=bytes(32))
    res = ct_log.audit_inclusion(h.server.cert, sct, fausse, proof, log.info)
    assert not res.valid
    assert "STH" in res.reason


def test_preuve_pour_une_autre_taille(h, journal):
    log, sct = journal
    leaf = ct_log.certificate_leaf_hash(h.server.cert, sct)
    proof = log.get_proof_by_hash(leaf, 5)
    res = ct_log.audit_inclusion(h.server.cert, sct, log.get_sth(), proof, log.info)
    assert not res.valid


def test_sct_d_un_autre_journal(h, journal):
    log, _ = journal
    autre = ct_log.CTLogServer("Autre Log")
    sct = autre.add_chain(h.server.cert, h.intermediate.cert)
    sth = autre.get_sth()
    proof = autre.get_proof_by_hash(ct_log.certificate_leaf_hash(h.server.cert, sct), 1)
    assert not ct_log.audit_inclusion(h.server.cert, sct, sth, proof, log.info).valid


def test_journal_refuse_chaine_incorrecte(h):
    log = ct_log.CTLogServer("TrustChain Log")
    with pytest.raises(ValueError):
        log.add_chain(h.server.cert, h.root.cert)
    assert len(log) == 0
