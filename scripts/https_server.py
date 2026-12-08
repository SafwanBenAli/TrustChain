"""Serveur HTTPS local avec les certificats de la PKI TrustChain.

Usage :
    python scripts/gen_pki.py                      # crée ./pki_out d'abord
    python scripts/https_server.py                 # HTTPS simple
    python scripts/https_server.py --mtls          # + authentification mutuelle
    python scripts/https_server.py --mtls --crl    # + contrôle de révocation

Clients possibles (dans un autre terminal) :
    curl --cacert pki_out/root.crt https://localhost:8443/
    curl --cacert pki_out/root.crt --cert pki_out/client-chain.pem \\
         --key pki_out/client.key https://localhost:8443/
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from trustchain import tls  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("pki_dir", nargs="?", default="pki_out", type=Path)
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--mtls", action="store_true", help="exiger un certificat client")
    parser.add_argument("--crl", action="store_true", help="refuser les clients révoqués")
    args = parser.parse_args()

    d = args.pki_dir
    if not (d / "server-chain.pem").exists():
        sys.exit(f"{d}/server-chain.pem introuvable : lancez d'abord scripts/gen_pki.py")
    if args.crl and not args.mtls:
        sys.exit("--crl n'a de sens qu'avec --mtls")

    ctx = tls.server_context(
        d / "server-chain.pem",
        d / "server.key",
        client_ca=d / "root.crt" if args.mtls else None,
        crl=d / "intermediate.crl" if args.crl else None,
    )
    check = tls.client_check_from_dir(d, with_crl=args.crl) if args.mtls else None
    server = tls.make_https_server(ctx, port=args.port, client_check=check, verbose=True)

    mode = "authentification mutuelle" if args.mtls else "HTTPS simple"
    if args.crl:
        mode += " + CRL"
    print(f"Serveur TrustChain ({mode}) sur https://localhost:{args.port}/  (Ctrl+C pour arrêter)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nArrêt.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
