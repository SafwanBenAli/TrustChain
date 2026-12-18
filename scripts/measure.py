"""Mesures du projet : tailles, temps, coût de la CRL et taux de réussite.

Usage : python scripts/measure.py [dossier] [--rapide]

    dossier   où écrire les CSV (défaut : ./mesures)
    --rapide  moins de répétitions (pour un test rapide, résultats moins stables)

Les CSV (séparateur ;) sont lus directement par les graphiques du rapport LaTeX.
"""

import csv
import platform
import ssl
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import cryptography  # noqa: E402

from trustchain import measures, pki  # noqa: E402
from trustchain.testbench import build_cases, run_bench  # noqa: E402


def write_csv(path: Path, header: list[str], rows) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(header)
        w.writerows(rows)


def table(title: str, rows, unit: str, fmt: str) -> None:
    print(f"\n{title}")
    width = max(len(r[0]) for r in rows)
    for label, value in rows:
        print(f"  {label:{width}s}  {value:{fmt}} {unit}")


def main() -> None:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    fast = "--rapide" in sys.argv[1:]
    out = Path(args[0]) if args else Path("mesures")
    out.mkdir(parents=True, exist_ok=True)
    reps = 20 if fast else 200

    print(f"Machine : {platform.platform()}, Python {platform.python_version()}, "
          f"cryptography {cryptography.__version__}, {ssl.OPENSSL_VERSION}")
    print(f"Temps : médiane sur {reps} répétitions")

    h = pki.build_hierarchy()

    sizes = measures.sizes(h)
    table("Tailles (DER)", sizes, "octets", "6d")
    write_csv(out / "tailles.csv", ["objet", "octets"], sizes)

    times = measures.timings(h, reps)
    with tempfile.TemporaryDirectory() as tmp:
        times += measures.tls_requests(h, Path(tmp), max(5, reps // 4))
    table("Temps", times, "ms", "8.3f")
    write_csv(out / "temps.csv", ["operation", "mediane_ms"],
              [(label, f"{v:.4f}") for label, v in times])

    entries = (0, 10, 100, 1000) if fast else (0, 10, 100, 1000, 10000)
    crl = measures.crl_scaling(h, entries, max(5, reps // 4))
    print("\nCRL selon le nombre de certificats révoqués")
    print(f"  {'entrées':>8s}  {'taille (octets)':>15s}  {'validation (ms)':>15s}")
    for n, size, ms in crl:
        print(f"  {n:8d}  {size:15d}  {ms:15.3f}")
    write_csv(out / "crl.csv", ["entrees", "octets", "validation_ms"],
              [(n, size, f"{ms:.4f}") for n, size, ms in crl])

    rows = run_bench(build_cases(h))
    tc = sum(r.trustchain_ok for r in rows)
    banc = [("TrustChain", tc, len(rows))]
    if rows and rows[0].openssl is not None:
        banc.append(("OpenSSL", sum(bool(r.openssl_ok) for r in rows), len(rows)))
    print("\nBanc de test : verdicts conformes au verdict attendu")
    for name, ok, total in banc:
        print(f"  {name:10s} {ok}/{total} ({100 * ok / total:.0f} %)")
    write_csv(out / "banc.csv", ["validateur", "conformes", "total"], banc)

    print(f"\nCSV écrits dans {out.resolve()}")


if __name__ == "__main__":
    main()
