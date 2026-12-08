"""Démonstration pas à pas de l'attaque « certificat final utilisé comme autorité ».

Usage : python scripts/demo_attack.py [dossier]

Si un dossier est donné, la chaîne forgée y est écrite (forged-chain.pem,
root.crt) pour la rejouer à la main avec openssl verify.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402

from trustchain import pki  # noqa: E402
from trustchain.attack import TARGET_HOSTNAME, run_attack  # noqa: E402


def describe(cert: x509.Certificate) -> str:
    bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    return (
        f"{cert.subject.rfc4514_string()}\n"
        f"      émis par {cert.issuer.rfc4514_string()}\n"
        f"      basicConstraints CA={bc.ca}"
    )


def verdict(res) -> str:
    if res is None:
        return "non testé (openssl absent)"
    return ("ACCEPTÉ  " if res.valid else "REFUSÉ   ") + res.reason


def main() -> None:
    h = pki.build_hierarchy()

    print("1. L'attaquant possède un certificat final légitime et sa clé privée :")
    print("   ", describe(h.server.cert))

    r = run_attack(h)

    print(f"\n2. Il signe avec cette clé un faux certificat pour {TARGET_HOSTNAME} :")
    print("   ", describe(r.forged.cert))

    print("\n3. Chaîne présentée à la victime :")
    for i, cert in enumerate(r.chain):
        print(f"   [{i}] {cert.subject.rfc4514_string()}")
    print(f"   [{len(r.chain)}] {h.root.cert.subject.rfc4514_string()}  (racine de confiance)")

    print("\n4. Verdicts :")
    print(f"   validateur naïf (sans basicConstraints) : {verdict(r.naive)}")
    print(f"   naïf + contrôle basicConstraints         : {verdict(r.naive_fixed)}")
    print(f"   validateur TrustChain                    : {verdict(r.trustchain)}")
    print(f"   openssl verify                           : {verdict(r.openssl)}")

    if len(sys.argv) > 1:
        out = Path(sys.argv[1])
        out.mkdir(parents=True, exist_ok=True)
        pem = lambda c: c.public_bytes(serialization.Encoding.PEM)
        (out / "forged-chain.pem").write_bytes(b"".join(pem(c) for c in r.chain))
        (out / "root.crt").write_bytes(pem(h.root.cert))
        print(f"\nChaîne forgée écrite dans {out.resolve()}")


if __name__ == "__main__":
    main()
