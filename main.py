"""Démonstration complète de TrustChain : python main.py

Lance, dans l'ordre, tout ce que fait le projet et affiche un bilan :
  1. hiérarchie de certificats (racine, intermédiaire, serveur, client) ;
  2. banc de certificats piégés, comparé à openssl verify ;
  3. attaque banque.example : validateur naïf contre TrustChain.

Options :
  dossier        où écrire la PKI de démonstration (défaut : dossier temporaire)
"""

import sys
import tempfile
from pathlib import Path

from cryptography import x509

from trustchain import pki
from trustchain.attack import TARGET_HOSTNAME, run_attack
from trustchain.crl import create_crl, save_crl
from trustchain.testbench import build_cases, format_report, run_bench


def title(n: int, text: str) -> None:
    print(f"\n{'=' * 70}\n  ÉTAPE {n} — {text}\n{'=' * 70}\n")


def verdict(res) -> str:
    if res is None:
        return "non testé (openssl absent)"
    return ("ACCEPTÉ  " if res.valid else "REFUSÉ   ") + res.reason


# --- Étape 1 : hiérarchie ---------------------------------------------------------


def step_pki(out: Path) -> tuple[pki.Hierarchy, bool, str]:
    title(1, "Hiérarchie de certificats")
    h = pki.build_hierarchy()
    pki.save_hierarchy(h, out)
    save_crl(create_crl(h.intermediate), out / "intermediate.crl")
    for name in ("root", "intermediate", "server", "client"):
        c = getattr(h, name).cert
        bc = c.extensions.get_extension_for_class(x509.BasicConstraints).value
        role = f"CA, pathLen={bc.path_length}" if bc.ca else "certificat final"
        print(f"  {name:13s} {c.subject.rfc4514_string()}")
        print(f"  {'':13s} émis par {c.issuer.rfc4514_string()}  [{role}]")
    print(f"\n  Fichiers écrits dans {out}")
    ok = (out / "server-chain.pem").exists() and (out / "intermediate.crl").exists()
    return h, ok, "racine, intermédiaire, serveur, client et CRL générés"


# --- Étape 2 : banc de test ---------------------------------------------------------


def step_testbench(h: pki.Hierarchy) -> tuple[bool, str]:
    title(2, "Banc de certificats piégés : TrustChain contre openssl verify")
    rows = run_bench(build_cases(h))
    table, _, rest = format_report(rows).partition("\nMotifs :")
    print(table)
    print("\n".join(rest.strip().splitlines()[-2:]))
    ok = sum(r.trustchain_ok for r in rows)
    detail = f"TrustChain {ok}/{len(rows)}"
    if rows and rows[0].openssl is not None:
        detail += f", OpenSSL {sum(bool(r.openssl_ok) for r in rows)}/{len(rows)}"
    return ok == len(rows), detail


# --- Étape 3 : attaque --------------------------------------------------------------


def step_attack(h: pki.Hierarchy) -> tuple[bool, str]:
    title(3, f"Attaque : faux {TARGET_HOSTNAME} signé avec le certificat serveur")
    r = run_attack(h)
    print("  Chaîne présentée :")
    for i, c in enumerate(r.chain):
        print(f"    [{i}] {c.subject.rfc4514_string()}")
    print("\n  Verdicts :")
    print(f"    validateur naïf (sans basicConstraints) : {verdict(r.naive)}")
    print(f"    naïf + contrôle basicConstraints         : {verdict(r.naive_fixed)}")
    print(f"    validateur TrustChain                    : {verdict(r.trustchain)}")
    print(f"    openssl verify                           : {verdict(r.openssl)}")
    blocked = [v for v in (r.naive_fixed, r.trustchain, r.openssl) if v is not None]
    ok = r.naive.valid and not any(v.valid for v in blocked)
    return ok, f"naïf accepte, {len(blocked)} validateurs refusent"


# --- Bilan ------------------------------------------------------------------------


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    tmp = None
    if args:
        out = Path(args[0])
    else:
        tmp = tempfile.TemporaryDirectory()
        out = Path(tmp.name)

    results: list[tuple[str, bool, str]] = []
    try:
        h, ok, detail = step_pki(out)
        results.append(("Hiérarchie", ok, detail))
        results.append(("Banc de test", *step_testbench(h)))
        results.append(("Attaque", *step_attack(h)))
    finally:
        if tmp is not None:
            tmp.cleanup()

    print(f"\n{'=' * 70}\n  BILAN\n{'=' * 70}\n")
    for name, ok, detail in results:
        print(f"  [{'OK' if ok else 'ÉCHEC':5s}] {name:20s} {detail}")
    failures = sum(not ok for _, ok, _ in results)
    print(f"\n  {len(results) - failures}/{len(results)} étapes réussies")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
