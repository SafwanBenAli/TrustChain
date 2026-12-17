"""Journal de transparence : ajout de certificats, tête d'arbre signée, preuve d'inclusion.

Usage : python scripts/ct_log_demo.py [nombre de certificats, défaut 10]
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from trustchain import ct_log, pki  # noqa: E402


def main() -> None:
    n = max(1, int(sys.argv[1])) if len(sys.argv) > 1 else 10
    h = pki.build_hierarchy()
    log = ct_log.CTLogServer("TrustChain Log")

    target = n // 2
    for i in range(n):
        cert = h.server.cert if i == target else pki.create_server_cert(
            h.intermediate, [f"site{i}.example"]).cert
        sct = log.add_chain(cert, h.intermediate.cert)
        if i == target:
            sct_server = sct
    sth = log.get_sth()
    print(f"Journal '{log.info.name}' : {sth.tree_size} certificats")
    print(f"  racine de l'arbre : {sth.root_hash.hex()}")

    leaf = ct_log.certificate_leaf_hash(h.server.cert, sct_server)
    proof = log.get_proof_by_hash(leaf, sth.tree_size)
    print(f"\nPreuve d'inclusion du certificat serveur (feuille {proof.leaf_index}) :")
    for p in proof.audit_path:
        print(f"  {p.hex()}")
    print(f"  {len(proof.audit_path)} hachés × 32 octets = {32 * len(proof.audit_path)} octets")

    print("\nAudit :")
    print("  vrai certificat :", ct_log.audit_inclusion(h.server.cert, sct_server, sth, proof,
                                                       log.info).reason)
    faux = pki.create_server_cert(h.intermediate, ["localhost"]).cert
    print("  faux certificat :", ct_log.audit_inclusion(faux, sct_server, sth, proof,
                                                       log.info).reason)


if __name__ == "__main__":
    main()
