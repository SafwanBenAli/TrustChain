"""Démonstration complète de TrustChain : python main.py

Lance, dans l'ordre, tout ce que fait le projet et affiche un bilan :
  1. hiérarchie de certificats (racine, intermédiaire, serveur, client) ;
  2. banc de certificats piégés, comparé à openssl verify ;
  3. attaque banque.example : validateur naïf contre TrustChain ;
  4. serveur HTTPS avec authentification mutuelle et révocation par CRL ;
  5. tests automatiques (pytest).

Options :
  --pause        attend Entrée entre les étapes (pour la soutenance)
  --sans-tests   saute l'étape 5
  dossier        où écrire la PKI de démonstration (défaut : dossier temporaire)
"""

import http.client
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography import x509

from trustchain import pki, tls
from trustchain.attack import TARGET_HOSTNAME, run_attack
from trustchain.crl import create_crl, revoke, save_crl
from trustchain.testbench import build_cases, format_report, run_bench

ROOT = Path(__file__).resolve().parent
PAUSE = "--pause" in sys.argv[1:]


def title(n: int, text: str) -> None:
    print(f"\n{'=' * 70}\n  ÉTAPE {n} — {text}\n{'=' * 70}\n")


def pause() -> None:
    if not PAUSE:
        return
    try:
        input("\n[Entrée] pour continuer… ")
    except EOFError:
        pass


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


# --- Étape 4 : HTTPS ----------------------------------------------------------------


def request(port: int, ctx) -> tuple[int | str, str]:
    conn = http.client.HTTPSConnection("localhost", port, context=ctx, timeout=5)
    try:
        conn.request("GET", "/")
        resp = conn.getresponse()
        body = resp.read().decode().strip().replace("\n", "\n      ")
        return resp.status, f"HTTP {resp.status}\n      {body}"
    except OSError as exc:
        return "refusé", f"REFUSÉ pendant le handshake TLS : {exc}"
    finally:
        conn.close()


def serve(out: Path):
    ctx = tls.server_context(out / "server-chain.pem", out / "server.key",
                             client_ca=out / "root.crt", crl=out / "intermediate.crl")
    server = tls.make_https_server(ctx, port=0, client_check=tls.client_check_from_dir(out))
    return tls.running_server(server)


def step_https(h: pki.Hierarchy, out: Path) -> tuple[bool, str]:
    title(4, "Serveur HTTPS avec authentification mutuelle et CRL")
    anonyme = tls.client_context(out / "root.crt")
    client = tls.client_context(out / "root.crt", cert=out / "client-chain.pem",
                                key=out / "client.key")
    with serve(out) as port:
        print(f"  Serveur sur https://localhost:{port}/ (TLS 1.3, certificat client exigé)\n")
        a, text = request(port, anonyme)
        print(f"  a) client sans certificat :\n      {text}\n")
        b, text = request(port, client)
        print(f"  b) client avec certificat :\n      {text}")
    pause()

    print("\n  c) l'intermédiaire révoque le certificat client et republie sa CRL")
    crl = revoke(create_crl(h.intermediate), h.intermediate, h.client.cert)
    save_crl(crl, out / "intermediate.crl")
    with serve(out) as port:
        print("     serveur relancé avec la nouvelle CRL\n")
        d, text = request(port, client)
        print(f"  d) même client, après révocation :\n      {text}")
    ok = (a, b, d) == ("refusé", 200, "refusé")
    return ok, f"anonyme {a}, client {b}, client révoqué {d}"


# --- Étape 5 : tests automatiques -------------------------------------------------


def step_pytest() -> tuple[bool, str]:
    title(5, "Tests automatiques (pytest)")
    r = subprocess.run([sys.executable, "-m", "pytest", "-q"], cwd=ROOT,
                       capture_output=True, text=True)
    lines = r.stdout.strip().splitlines()
    print(f"  {lines[-1] if lines else r.stderr.strip()}")
    return r.returncode == 0, lines[-1] if lines else "pytest n'a rien affiché"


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
        pause()
        results.append(("Banc de test", *step_testbench(h)))
        pause()
        results.append(("Attaque", *step_attack(h)))
        pause()
        results.append(("HTTPS + mTLS + CRL", *step_https(h, out)))
        if "--sans-tests" not in sys.argv[1:]:
            pause()
            results.append(("Tests pytest", *step_pytest()))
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
