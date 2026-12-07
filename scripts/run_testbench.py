"""Lance le banc de certificats piégés et compare avec openssl verify.

Usage : python scripts/run_testbench.py [--sans-openssl]
Code de sortie non nul si TrustChain s'écarte d'un verdict attendu.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from trustchain.testbench import format_report, openssl_available, run_bench  # noqa: E402


def main() -> None:
    with_openssl = "--sans-openssl" not in sys.argv[1:]
    if with_openssl and not openssl_available():
        print("openssl introuvable : comparaison désactivée.\n")
    rows = run_bench(with_openssl=with_openssl)
    print(format_report(rows))
    sys.exit(0 if all(r.trustchain_ok for r in rows) else 1)


if __name__ == "__main__":
    main()
