"""Révoque un certificat et republie la CRL de l'intermédiaire.

Usage : python scripts/revoke.py <certificat.crt> [dossier]
(dossier par défaut : ./pki_out, tel que produit par gen_pki.py)
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402

from trustchain.crl import create_crl, load_crl, revoke, save_crl  # noqa: E402
from trustchain.pki import Identity  # noqa: E402


def main() -> None:
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    cert = x509.load_pem_x509_certificate(Path(sys.argv[1]).read_bytes())
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("pki_out")

    inter = Identity(
        x509.load_pem_x509_certificate((out / "intermediate.crt").read_bytes()),
        serialization.load_pem_private_key(
            (out / "intermediate.key").read_bytes(), password=None
        ),
    )
    if cert.issuer != inter.cert.subject:
        sys.exit("Ce certificat n'a pas été émis par l'intermédiaire.")

    crl_path = out / "intermediate.crl"
    crl = load_crl(crl_path) if crl_path.exists() else create_crl(inter)
    crl = revoke(crl, inter, cert)
    save_crl(crl, crl_path)

    number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    print(f"Révoqué : {cert.subject.rfc4514_string()} (série {cert.serial_number:x})")
    print(f"CRL n°{number} : {len(crl)} entrée(s), écrite dans {crl_path.resolve()}")


if __name__ == "__main__":
    main()
