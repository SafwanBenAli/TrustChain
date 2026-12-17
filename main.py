"""Démonstration complète de TrustChain : python main.py

Lance, dans l'ordre, tout ce que fait le projet et affiche un bilan :
  1. hiérarchie de certificats (racine, intermédiaire, serveur, client) ;
  2. banc de certificats piégés, comparé à openssl verify ;
  3. attaque banque.example : validateur naïf contre TrustChain ;
  4. serveur HTTPS avec authentification mutuelle et révocation par CRL ;
  5. répondeur OCSP ;
  6. journal de transparence (arbre de Merkle, preuves d'inclusion) ;
  7. chaîne ML-DSA et comparaison des tailles avec ECDSA ;
  8. tests automatiques (pytest).

Options :
  --pause        attend Entrée entre les étapes (pour la soutenance)
  --sans-tests   saute l'étape 8
  dossier        où écrire la PKI de démonstration (défaut : dossier temporaire)
"""

import http.client
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography import x509

from trustchain import ct_log, ocsp, pki, pqc, tls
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


# --- Étape 5 : OCSP -----------------------------------------------------------------


def step_ocsp(h: pki.Hierarchy) -> tuple[bool, str]:
    title(5, "Répondeur OCSP de l'intermédiaire")
    responder = ocsp.OcspResponder(h.intermediate)
    responder.register(h.server.cert)
    responder.register(h.client.cert)
    responder.load_crl(revoke(create_crl(h.intermediate), h.intermediate, h.client.cert))
    inconnu = pki.create_server_cert(h.intermediate, ["jamais-declare.local"]).cert
    autre = pki.build_hierarchy()

    cases = [
        ("certificat serveur", h.server.cert, h.intermediate.cert, "GOOD"),
        ("certificat client (révoqué par la CRL)", h.client.cert, h.intermediate.cert,
         "REVOKED"),
        ("série jamais déclarée", inconnu, h.intermediate.cert, "UNKNOWN"),
        ("certificat d'une autre PKI", autre.server.cert, autre.intermediate.cert,
         "UNAUTHORIZED"),
    ]
    got = []
    with tls.running_server(ocsp.make_ocsp_server(responder)) as port:
        url = f"http://127.0.0.1:{port}/"
        print(f"  Répondeur sur {url} (requêtes avec nonce, réponses signées et vérifiées)\n")
        for label, cert, issuer, _ in cases:
            res = ocsp.query_ocsp(url, cert, issuer)
            status = res.status.name if res.status else res.reason.rsplit(" ", 1)[-1]
            got.append(status)
            print(f"  {label:40s} {'ACCEPTÉ ' if res.ok else 'REFUSÉ  '} {res.reason}")
    ok = got == [c[3] for c in cases]
    return ok, " / ".join(got)


# --- Étape 6 : Certificate Transparency ----------------------------------------------


def step_ct(h: pki.Hierarchy) -> tuple[bool, str]:
    title(6, "Journal de transparence : arbre de Merkle et preuve d'inclusion")
    log = ct_log.CTLogServer("TrustChain Log")
    for i in range(5):
        log.add_chain(pki.create_server_cert(h.intermediate, [f"site{i}.example"]).cert,
                      h.intermediate.cert)
    sct = log.add_chain(h.server.cert, h.intermediate.cert)
    for i in range(5, 11):
        log.add_chain(pki.create_server_cert(h.intermediate, [f"site{i}.example"]).cert,
                      h.intermediate.cert)
    sth = log.get_sth()
    proof = log.get_proof_by_hash(ct_log.certificate_leaf_hash(h.server.cert, sct),
                                  sth.tree_size)
    print(f"  {sth.tree_size} certificats journalisés, racine {sth.root_hash.hex()[:32]}…")
    print(f"  preuve d'inclusion du serveur : {len(proof.audit_path)} hachés "
          f"({32 * len(proof.audit_path)} octets)\n")
    vrai = ct_log.audit_inclusion(h.server.cert, sct, sth, proof, log.info)
    faux_cert = pki.create_server_cert(h.intermediate, ["localhost"]).cert
    faux = ct_log.audit_inclusion(faux_cert, sct, sth, proof, log.info)
    print(f"  vrai certificat     : {vrai.reason}")
    print(f"  certificat inconnu  : {faux.reason}")
    return vrai.valid and not faux.valid, f"arbre de {sth.tree_size}, preuve vérifiée"


# --- Étape 7 : ML-DSA -----------------------------------------------------------------


def step_mldsa() -> tuple[bool, str]:
    title(7, "Chaîne post-quantique ML-DSA : validation et tailles")
    reports = pqc.compare()
    print("  " + pqc.format_report(reports).replace("\n", "\n  "))
    ok = all(r.trustchain.valid and (r.openssl is None or r.openssl.valid) for r in reports)
    mid = next(r for r in reports if r.algorithm == "ml-dsa-65")
    return ok, f"ML-DSA-65 : {mid.tls_auth / reports[0].tls_auth:.0f}× ECDSA par handshake"


# --- Étape 8 : tests automatiques -------------------------------------------------


def step_pytest() -> tuple[bool, str]:
    title(8, "Tests automatiques (pytest)")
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
        pause()
        results.append(("OCSP", *step_ocsp(h)))
        pause()
        results.append(("Transparence (CT)", *step_ct(h)))
        pause()
        results.append(("ML-DSA", *step_mldsa()))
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
