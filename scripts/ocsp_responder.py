"""Répondeur OCSP de l'intermédiaire TrustChain, sur HTTP.

Usage :
    python scripts/gen_pki.py                      # crée ./pki_out d'abord
    python scripts/ocsp_responder.py               # http://127.0.0.1:8888/

Le répondeur connaît les certificats serveur et client et reprend les
révocations de pki_out/intermediate.crl (scripts/revoke.py ; relancer le
répondeur ensuite). Client possible, dans un autre terminal :
    openssl ocsp -issuer pki_out/intermediate.crt -cert pki_out/server.crt \\
                 -url http://127.0.0.1:8888 -CAfile pki_out/root.crt
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402

from trustchain.crl import load_crl  # noqa: E402
from trustchain.ocsp import OcspResponder, make_ocsp_server  # noqa: E402
from trustchain.pki import Identity  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("pki_dir", nargs="?", default="pki_out", type=Path)
    parser.add_argument("--port", type=int, default=8888)
    args = parser.parse_args()

    d = args.pki_dir
    if not (d / "intermediate.key").exists():
        sys.exit(f"{d}/intermediate.key introuvable : lancez d'abord scripts/gen_pki.py")
    inter = Identity(
        x509.load_pem_x509_certificate((d / "intermediate.crt").read_bytes()),
        serialization.load_pem_private_key((d / "intermediate.key").read_bytes(), None),
    )
    responder = OcspResponder(inter)
    for name in ("server", "client"):
        responder.register(x509.load_pem_x509_certificate((d / f"{name}.crt").read_bytes()))
    if (d / "intermediate.crl").exists():
        responder.load_crl(load_crl(d / "intermediate.crl"))

    server = make_ocsp_server(responder, port=args.port)
    print(f"Répondeur OCSP sur http://127.0.0.1:{args.port}/ (Ctrl+C pour arrêter)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
