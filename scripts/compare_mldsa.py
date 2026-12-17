"""Chaîne de certificats ML-DSA : validation et comparaison des tailles avec ECDSA.

Usage : python scripts/compare_mldsa.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from trustchain import pqc  # noqa: E402


def main() -> None:
    print(pqc.format_report(pqc.compare()))


if __name__ == "__main__":
    main()
