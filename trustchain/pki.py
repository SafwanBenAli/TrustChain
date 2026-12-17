"""Construction de la hiérarchie de certificats X.509.

Hiérarchie :
    Racine (hors ligne)  --signe-->  Intermédiaire  --signe-->  certificats finaux
                                                              (serveur, client)

Choix :
- ECDSA P-256 avec SHA-256 (signatures courtes, standard dans TLS).
  ML-DSA (FIPS 204, post-quantique) est aussi disponible pour comparer :
  `build_hierarchy(algorithm="ml-dsa-65")`.
- Racine : pathLen=1 (elle ne peut signer qu'un niveau d'autorité en dessous).
- Intermédiaire : pathLen=0 (elle ne peut signer que des certificats finaux).
- Certificats finaux : CA=False, keyUsage digitalSignature, extendedKeyUsage
  serverAuth ou clientAuth, subjectAltName obligatoire pour le serveur.

La fonction `issue_certificate` est volontairement générique : elle sert aussi
à fabriquer les certificats piégés des tests du validateur et le faux
certificat de l'attaque.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

# Durées de validité (en jours)
ROOT_VALIDITY_DAYS = 3650          # 10 ans
INTERMEDIATE_VALIDITY_DAYS = 1825  # 5 ans
LEAF_VALIDITY_DAYS = 365           # 1 an

# Algorithmes de signature disponibles : nom -> fabrique de clé privée
DEFAULT_ALGORITHM = "ecdsa-p256"
KEY_FACTORIES = {
    "ecdsa-p256": lambda: ec.generate_private_key(ec.SECP256R1()),
    "ml-dsa-44": mldsa.MLDSA44PrivateKey.generate,
    "ml-dsa-65": mldsa.MLDSA65PrivateKey.generate,
    "ml-dsa-87": mldsa.MLDSA87PrivateKey.generate,
}


@dataclass
class Identity:
    """Un certificat et sa clé privée."""

    cert: x509.Certificate
    key: ec.EllipticCurvePrivateKey  # ou clé ML-DSA (voir KEY_FACTORIES)


def generate_key(algorithm: str = DEFAULT_ALGORITHM):
    try:
        return KEY_FACTORIES[algorithm]()
    except KeyError:
        raise ValueError(
            f"Algorithme inconnu : {algorithm} (choix : {', '.join(KEY_FACTORIES)})"
        ) from None


def signature_hash(private_key) -> hashes.HashAlgorithm | None:
    """Condensat à passer à `sign` : SHA-256 pour ECDSA, aucun pour ML-DSA
    (ML-DSA « pur » signe le message entier, sans pré-hachage)."""
    return hashes.SHA256() if isinstance(private_key, ec.EllipticCurvePrivateKey) else None


def make_name(common_name: str, org: str = "TrustChain") -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "FR"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def issue_certificate(
    subject: x509.Name,
    subject_key,
    issuer: Identity | None,
    *,
    is_ca: bool = False,
    path_length: int | None = None,
    key_usage: dict | None = None,
    extended_key_usage: list | None = None,
    san_dns: list[str] | None = None,
    not_before: dt.datetime | None = None,
    not_after: dt.datetime | None = None,
    validity_days: int = LEAF_VALIDITY_DAYS,
    include_basic_constraints: bool = True,
    extra_extensions: list[tuple[x509.ExtensionType, bool]] | None = None,
    signing_key=None,
) -> x509.Certificate:
    """Émet un certificat. `issuer=None` produit un certificat auto-signé.

    `signing_key` permet de forcer une clé de signature différente de celle
    de l'émetteur (utile pour fabriquer un certificat à signature invalide).
    `extra_extensions` ajoute des extensions quelconques, sous la forme
    (extension, critique).
    """
    if issuer is None:
        issuer_name = subject
        issuer_pub = subject_key.public_key()
        sign_key = subject_key
    else:
        issuer_name = issuer.cert.subject
        issuer_pub = issuer.key.public_key()
        sign_key = issuer.key
    if signing_key is not None:
        sign_key = signing_key

    not_before = not_before or (_now() - dt.timedelta(minutes=5))
    not_after = not_after or (not_before + dt.timedelta(days=validity_days))

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(subject_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_pub),
            critical=False,
        )
    )

    if include_basic_constraints:
        builder = builder.add_extension(
            x509.BasicConstraints(ca=is_ca, path_length=path_length if is_ca else None),
            critical=True,
        )

    if key_usage is None:
        key_usage = (
            {"key_cert_sign": True, "crl_sign": True}
            if is_ca
            else {"digital_signature": True}
        )
    ku_fields = dict(
        digital_signature=False,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=False,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    )
    ku_fields.update(key_usage)
    builder = builder.add_extension(x509.KeyUsage(**ku_fields), critical=True)

    if extended_key_usage:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage(extended_key_usage), critical=False
        )

    if san_dns:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in san_dns]),
            critical=False,
        )

    for extension, critical in extra_extensions or []:
        builder = builder.add_extension(extension, critical=critical)

    return builder.sign(sign_key, signature_hash(sign_key))


# --- Constructeurs de haut niveau -------------------------------------------


def create_root_ca(
    cn: str = "TrustChain Root CA", algorithm: str = DEFAULT_ALGORITHM
) -> Identity:
    key = generate_key(algorithm)
    cert = issue_certificate(
        make_name(cn), key, None,
        is_ca=True, path_length=1, validity_days=ROOT_VALIDITY_DAYS,
    )
    return Identity(cert, key)


def create_intermediate_ca(
    root: Identity,
    cn: str = "TrustChain Intermediate CA",
    algorithm: str = DEFAULT_ALGORITHM,
) -> Identity:
    key = generate_key(algorithm)
    cert = issue_certificate(
        make_name(cn), key, root,
        is_ca=True, path_length=0, validity_days=INTERMEDIATE_VALIDITY_DAYS,
    )
    return Identity(cert, key)


def create_server_cert(
    issuer: Identity, hostnames: list[str], algorithm: str = DEFAULT_ALGORITHM
) -> Identity:
    key = generate_key(algorithm)
    cert = issue_certificate(
        make_name(hostnames[0]), key, issuer,
        is_ca=False,
        extended_key_usage=[ExtendedKeyUsageOID.SERVER_AUTH],
        san_dns=hostnames,
    )
    return Identity(cert, key)


def create_client_cert(
    issuer: Identity, cn: str, algorithm: str = DEFAULT_ALGORITHM
) -> Identity:
    key = generate_key(algorithm)
    cert = issue_certificate(
        make_name(cn), key, issuer,
        is_ca=False,
        extended_key_usage=[ExtendedKeyUsageOID.CLIENT_AUTH],
    )
    return Identity(cert, key)


@dataclass
class Hierarchy:
    root: Identity
    intermediate: Identity
    server: Identity
    client: Identity


def build_hierarchy(
    server_names: list[str] | None = None, algorithm: str = DEFAULT_ALGORITHM
) -> Hierarchy:
    """Hiérarchie complète, toutes les clés du même `algorithm`."""
    server_names = server_names or ["localhost", "trustchain.local"]
    root = create_root_ca(algorithm=algorithm)
    inter = create_intermediate_ca(root, algorithm=algorithm)
    return Hierarchy(
        root=root,
        intermediate=inter,
        server=create_server_cert(inter, server_names, algorithm),
        client=create_client_cert(inter, "client@trustchain.local", algorithm),
    )


# --- Sauvegarde PEM ----------------------------------------------------------


def save_identity(identity: Identity, directory: Path, name: str) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{name}.crt").write_bytes(
        identity.cert.public_bytes(serialization.Encoding.PEM)
    )
    key_path = directory / f"{name}.key"
    key_path.write_bytes(
        identity.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    key_path.chmod(0o600)


def save_hierarchy(h: Hierarchy, directory: Path) -> None:
    # La clé racine est rangée à part : en vrai elle resterait hors ligne.
    save_identity(h.root, directory / "root-offline", "root")
    save_identity(h.intermediate, directory, "intermediate")
    save_identity(h.server, directory, "server")
    save_identity(h.client, directory, "client")
    # Chaînes envoyées pendant le handshake TLS : feuille + intermédiaire
    for leaf in ("server", "client"):
        (directory / f"{leaf}-chain.pem").write_bytes(
            getattr(h, leaf).cert.public_bytes(serialization.Encoding.PEM)
            + h.intermediate.cert.public_bytes(serialization.Encoding.PEM)
        )
    (directory / "root.crt").write_bytes(
        h.root.cert.public_bytes(serialization.Encoding.PEM)
    )
