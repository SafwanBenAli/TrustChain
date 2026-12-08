"""Attaque : un certificat final utilisé comme autorité.

Scénario : l'attaquant possède un certificat final légitime (ici celui du
serveur, émis par l'intermédiaire) et sa clé privée. Il s'en sert pour signer
un faux certificat au nom de `banque.example`. La chaîne présentée est alors :

    faux banque.example  <--signé par--  serveur (CA=False)  <--  intermédiaire  <--  racine

Toutes les signatures sont valides. Seule l'extension basicConstraints du
certificat serveur (CA=False) interdit de l'utiliser comme autorité. Un
validateur qui oublie ce contrôle accepte donc la chaîne : c'est la faille
qui a touché Internet Explorer et d'autres bibliothèques au début des
années 2000.
"""

from __future__ import annotations

from cryptography.x509.oid import ExtendedKeyUsageOID

from trustchain import pki

TARGET_HOSTNAME = "banque.example"


def forge_certificate(
    signer: pki.Identity, hostname: str = TARGET_HOSTNAME
) -> pki.Identity:
    """Fabrique un faux certificat serveur pour `hostname`, signé par `signer`.

    `signer` est un certificat final : il n'a pas le droit de signer, mais
    rien dans la signature elle-même ne l'en empêche.
    """
    key = pki.generate_key()
    cert = pki.issue_certificate(
        pki.make_name(hostname, org="Banque"),
        key,
        signer,
        extended_key_usage=[ExtendedKeyUsageOID.SERVER_AUTH],
        san_dns=[hostname],
    )
    return pki.Identity(cert, key)
