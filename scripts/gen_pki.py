"""Génère la hiérarchie complète dans un dossier (par défaut ./pki_out).

Usage : python scripts/gen_pki.py [dossier]
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from trustchain.crl import create_crl, save_crl  # noqa: E402
from trustchain.pki import build_hierarchy, save_hierarchy  # noqa: E402


def main() -> None:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("pki_out")
    h = build_hierarchy()
    save_hierarchy(h, out)
    # CRL initiale (vide) publiée par l'intermédiaire
    save_crl(create_crl(h.intermediate), out / "intermediate.crl")
    for name, ident in vars(h).items():
        c = ident.cert
        print(f"{name:13s} {c.subject.rfc4514_string()}")
        print(f"{'':13s} émis par {c.issuer.rfc4514_string()}")
        print(f"{'':13s} valide jusqu'au {c.not_valid_after_utc:%Y-%m-%d}")
    print(f"\nFichiers écrits dans {out.resolve()}")


if __name__ == "__main__":
    main()
