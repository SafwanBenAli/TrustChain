# TrustChain
Implémentation d'une PKI (CA racine, intermédiaire, certificats X.509, CRL) et d'un validateur de chaîne de confiance audité en Python, incluant la démonstration et la correction d'une faille de contournement de basicConstraints. Projet de Cryptographie Avancée (Master CDSI - INSA Hauts-de-France)

## Installation

```bash
python -m venv .venv
source .venv/bin/activate           # Windows : .venv\Scripts\activate
pip install -r requirements.txt
```

## Utilisation

Tout le projet en une commande (hiérarchie, banc de test, attaque, HTTPS, tests) :

```bash
python main.py              # démonstration complète puis bilan
python main.py --pause      # Entrée entre les étapes, pour la soutenance
```

Chaque partie peut aussi être lancée seule :

```bash
python scripts/gen_pki.py           # génère la hiérarchie et la CRL dans ./pki_out
python scripts/revoke.py pki_out/server.crt   # révoque un certificat, republie la CRL
python scripts/run_testbench.py     # banc de certificats piégés vs openssl verify
python scripts/demo_attack.py       # attaque banque.example : naïf vs TrustChain vs openssl
python scripts/https_server.py --mtls --crl  # serveur HTTPS local (voir plus bas)
python -m pytest                    # lance les tests
```

## Arborescence

```
main.py            démonstration complète du projet
trustchain/        code du projet
  pki.py           Hiérarchie : racine, intermédiaire, certificats serveur et client
  validator.py     Validateur de chaîne de confiance
  crl.py           Révocation : CRL publiée par l'intermédiaire
  testbench.py     Banc de certificats piégés, comparaison avec openssl verify
  attack.py        Attaque : certificat final utilisé comme autorité
  tls.py           Serveur HTTPS local, authentification mutuelle
scripts/           scripts en ligne de commande
tests/             tests pytest
```

## Avancement

- [x] 1. Hiérarchie de certificats (racine hors ligne, intermédiaire, feuilles)
- [x] 2. Validateur de chaîne (signatures, dates, basicConstraints, pathLen, SAN)
- [x] 3. Révocation par CRL
- [x] 4. Banc de test de certificats piégés + comparaison avec `openssl verify`
- [x] 5. Serveur HTTPS local et authentification mutuelle
- [x] Attaque : certificat final utilisé comme autorité (banque.example)
- [ ] Extensions : OCSP, Certificate Transparency, chaîne ML-DSA

## Choix techniques

| Élément | Choix | Raison |
|---|---|---|
| Signature | ECDSA P-256 + SHA-256 | standard TLS, signatures courtes |
| Racine | CA, pathLen=1, 10 ans | ne signe qu'un niveau d'intermédiaire |
| Intermédiaire | CA, pathLen=0, 5 ans | ne signe que des certificats finaux |
| Feuilles | CA=False, 1 an, EKU serverAuth/clientAuth | ne peuvent pas signer de certificats |
| CRL | émise par l'intermédiaire, 7 jours, cRLNumber + cRLReason | liste courte et fraîche ; périmée = refusée |
| Contrôle CRL | signature, cRLSign, last/nextUpdate, n° de série | une CRL falsifiée ou ancienne ne doit pas compter |
| Nom d'hôte | subjectAltName obligatoire, pas de repli sur le CN | RFC 6125, comme les navigateurs |
| Extensions critiques | refus de toute extension critique non interprétée | RFC 5280 §4.2 |
| Algorithme accepté | ECDSA seul, tout autre refusé | la PKI n'émet que de l'ECDSA ; pas de code non testé |
| TLS | 1.3 minimum, client et serveur | versions antérieures inutiles en local |
| Authentification mutuelle | CERT_REQUIRED, racine TrustChain seule, CRL du certificat client | un client révoqué ou d'une autre PKI est refusé |

## Banc de test

`scripts/run_testbench.py` soumet 16 cas (1 valide, 15 piégés) à TrustChain et à
`openssl verify` (mêmes racines, nom d'hôte, usage et CRL) :

| Cas | Attendu | TrustChain | OpenSSL |
|---|---|---|---|
| valide (CRL à jour) | accepté | accepté | accepté |
| expiré | refusé | refusé | refusé (error 10) |
| pas encore valide | refusé | refusé | refusé (error 9) |
| mauvais nom d'hôte | refusé | refusé | refusé (error 62) |
| signature invalide | refusé | refusé | refusé (error 7) |
| révoqué par la CRL | refusé | refusé | refusé (error 23) |
| certificat final utilisé comme autorité | refusé | refusé | refusé (error 79) |
| pathLen dépassé | refusé | refusé | refusé (error 25) |
| auto-signé non approuvé | refusé | refusé | refusé (error 18) |
| racine inconnue | refusé | refusé | refusé (error 20) |
| autorité sans keyCertSign | refusé | refusé | refusé (error 79) |
| autorité sans basicConstraints | refusé | refusé | refusé (error 79) |
| mauvais usage (clientAuth pour un serveur) | refusé | refusé | refusé (error 26) |
| sans subjectAltName (nom dans le CN) | refusé | refusé | **accepté** |
| extension critique inconnue | refusé | refusé | refusé (error 34) |
| certificat final sans digitalSignature | refusé | refusé | refusé (error 26) |

Seule divergence : sans SAN, OpenSSL retombe sur le CN ; TrustChain l'exige.

## Attaque : certificat final utilisé comme autorité

L'attaquant possède un certificat final légitime (celui du serveur, `CA=False`)
et sa clé privée. Il s'en sert pour signer un faux certificat `banque.example`.
Toutes les signatures de la chaîne sont valides : seule l'extension
basicConstraints du certificat serveur interdit de l'utiliser comme autorité.

```
faux banque.example  <--  serveur (CA=False)  <--  intermédiaire  <--  racine
```

`python scripts/demo_attack.py` soumet la chaîne forgée à quatre validateurs :

| Validateur | Verdict | Motif |
|---|---|---|
| naïf (signatures, dates, noms, SAN) | **accepté** | aucun contrôle des droits d'autorité |
| naïf + contrôle basicConstraints | refusé | le serveur n'est pas une autorité (CA=False) |
| TrustChain | refusé | Émetteur sans CA=True |
| `openssl verify` | refusé | error 79 : invalid CA certificate |

La correction minimale tient en un seul contrôle : pour chaque émetteur de la
chaîne, exiger basicConstraints avec `CA=True`. Cette erreur a réellement
existé (Internet Explorer, 2002, et plusieurs bibliothèques TLS).

## Serveur HTTPS et authentification mutuelle

```bash
python scripts/gen_pki.py                          # crée ./pki_out
python scripts/https_server.py --mtls --crl        # dans un premier terminal

# dans un second terminal
curl --cacert pki_out/root.crt https://localhost:8443/              # refusé : certificat client exigé
curl --cacert pki_out/root.crt --cert pki_out/client-chain.pem \
     --key pki_out/client.key https://localhost:8443/                # accepté
python scripts/revoke.py pki_out/client.crt        # puis relancer le serveur : client refusé
```

Le module `ssl` (OpenSSL) fait le handshake, puis le serveur repasse le
certificat client au validateur TrustChain et répond 403 s'il le refuse.

| Scénario | Résultat |
|---|---|
| client qui fait confiance à la racine TrustChain | accepté, TLS 1.3 |
| nom d'hôte absent du SAN (127.0.0.1) | refusé par le client |
| client qui fait confiance à une autre racine | refusé par le client |
| mTLS, client sans certificat | refusé : `certificate required` |
| mTLS, certificat client valide | accepté, revalidé par TrustChain |
| mTLS, client d'une autre PKI | refusé |
| mTLS, certificat serveur présenté comme client | refusé (EKU serverAuth seulement) |
| mTLS + CRL, client révoqué | refusé : `certificate revoked` |
| CRL connue de TrustChain seulement, client révoqué | handshake OK, puis 403 |
