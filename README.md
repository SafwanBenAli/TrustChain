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
python scripts/measure.py          # mesures : tailles, temps, CRL, banc (CSV dans ./mesures)
python scripts/ocsp_responder.py    # répondeur OCSP de l'intermédiaire
python scripts/ct_log_demo.py       # journal CT : arbre de Merkle, preuve d'inclusion
python scripts/compare_mldsa.py     # chaîne ML-DSA, tailles comparées à ECDSA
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
  measures.py      Mesures : tailles, temps, coût de la CRL
  ocsp.py          OCSP : réponses signées, répondeur HTTP, client avec nonce
  ct.py            Certificate Transparency : SCT signés par un journal
  ct_log.py        Journal CT : arbre de Merkle, tête d'arbre signée, preuves d'inclusion
  pqc.py           Chaîne ML-DSA (post-quantique) et comparaison des tailles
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
- [x] Extension : répondeur OCSP minimal
- [x] Extension : journal de transparence (arbre de Merkle, preuves d'inclusion)
- [x] Extension : chaîne de certificats ML-DSA et comparaison des tailles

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
| Algorithme accepté | ECDSA ou ML-DSA (44/65/87), tout autre refusé | les seuls que la PKI émet ; pas de code non testé |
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

## Mesures

`python scripts/measure.py` affiche les mesures et les écrit en CSV (séparateur `;`)
dans `./mesures`, pour les graphiques du rapport. Les temps sont des médianes et
dépendent de la machine ; les tailles sont fixes à quelques octets près
(une signature ECDSA DER fait 70 à 72 octets).

| Mesure | Valeur |
|---|---|
| Clé publique ECDSA P-256 | 91 octets |
| Signature ECDSA | ~71 octets |
| Certificat serveur | ~545 octets |
| Chaîne envoyée par le serveur | ~1 Ko |
| Validation d'une chaîne | ~0,3 ms |
| CRL de 10 000 entrées | ~530 Ko, validation ~12 ms |
| Requête HTTPS avec authentification mutuelle | ~4 ms |

## Répondeur OCSP

`OcspResponder` (dans `trustchain/ocsp.py`) répond pour l'intermédiaire.
Il connaît les certificats émis et les révocations, qu'il peut reprendre
de la CRL : OCSP et CRL donnent donc toujours le même verdict.
Le service HTTP accepte les requêtes en POST et en GET (RFC 6960, annexe A).

```bash
python scripts/gen_pki.py && python scripts/revoke.py pki_out/client.crt
python scripts/ocsp_responder.py                   # dans un premier terminal
openssl ocsp -issuer pki_out/intermediate.crt -cert pki_out/client.crt \
             -url http://127.0.0.1:8888 -CAfile pki_out/root.crt
# Response verify OK / client.crt: revoked / Reason: keyCompromise
```

| Requête | Réponse |
|---|---|
| certificat émis, non révoqué | `good`, signée, valable 1 h |
| certificat révoqué (CRL ou `revoke`) | `revoked`, date et motif |
| numéro de série jamais émis | `unknown` |
| certificat d'une autre autorité | `unauthorized` (non signée) |
| requête illisible | `malformedRequest` (non signée) |

Le client (`query_ocsp`) envoie un nonce aléatoire et refuse une réponse qui
ne le recopie pas : une ancienne réponse `good` rejouée après une
révocation est ainsi détectée. Il vérifie aussi la signature (de
l'intermédiaire, ou d'un répondeur délégué portant `id-kp-OCSPSigning`) et
les dates. Les condensats SHA-1 (défaut de `openssl ocsp`) et SHA-256 de
l'émetteur sont acceptés.

## Journal de transparence des certificats

`trustchain/ct_log.py` implémente un journal CT en mémoire (RFC 6962,
algorithmes de la RFC 9162 §2.1) :

- chaque certificat ajouté devient une feuille `SHA-256(0x00 || entrée)` ;
  les nœuds internes valent `SHA-256(0x01 || gauche || droite)`. Ces préfixes
  empêchent de faire passer un nœud interne pour une feuille ;
- à l'ajout, le journal renvoie un SCT, vérifiable avec `trustchain/ct.py` ;
- la tête d'arbre signée (STH) porte la taille de l'arbre et sa racine,
  signées par la clé du journal ;
- la preuve d'inclusion d'une feuille est la liste des hachés frères sur le
  chemin vers la racine, soit ⌈log2 n⌉ hachés au plus : 4 pour 12 certificats,
  20 (640 octets) pour un million.

L'auditeur recalcule la feuille à partir du certificat et du SCT, puis
remonte jusqu'à la racine et la compare à celle de la STH. Le calcul de la
racine est vérifié sur le vecteur de référence de la RFC 6962.

| Contrôle | Résultat |
|---|---|
| certificat journalisé, preuve et STH correctes | inclus |
| autre certificat présenté avec le SCT et la preuve du vrai | refusé : absent du journal |
| STH dont la racine a été modifiée | refusé : signature de la STH invalide |
| preuve calculée pour une autre taille d'arbre | refusé |
| SCT d'un autre journal | refusé |
| certificat non signé par l'émetteur annoncé | refusé à l'ajout |

Les preuves de cohérence entre deux STH, qui détectent un journal qui
réécrit son passé, ne sont pas implémentées.

## Chaîne ML-DSA

`pki.build_hierarchy(algorithm="ml-dsa-65")` construit la même hiérarchie
avec ML-DSA (FIPS 204, signature post-quantique fondée sur les réseaux
euclidiens), encodée dans X.509 selon la RFC 9881. La bibliothèque
Il faut `cryptography` ≥ 51 (version testée) ; `openssl verify` la prend en charge depuis OpenSSL 3.5. Le validateur
accepte ML-DSA et vérifie que l'OID de signature correspond au jeu de
paramètres de la clé de l'émetteur. Les CRL ML-DSA fonctionnent aussi. Une
chaîne mixte, avec une racine ML-DSA au-dessus d'une intermédiaire ECDSA, est
également validée.

`python scripts/compare_mldsa.py` donne (tailles en octets) :

| Algorithme | Niveau NIST | Clé publique | Signature | Certificat serveur | Chaîne TLS | Auth. TLS | × ECDSA |
|---|---|---|---|---|---|---|---|
| ECDSA P-256 | 1 (classique) | 65 | ~71 | ~527 | ~1 025 | ~1 096 | 1 |
| ML-DSA-44 | 2 | 1 312 | 2 420 | 4 124 | 8 218 | 10 638 | 9,7 |
| ML-DSA-65 | 3 | 1 952 | 3 309 | 5 653 | 11 276 | 14 585 | 13,3 |
| ML-DSA-87 | 5 | 2 592 | 4 627 | 7 611 | 15 192 | 19 819 | 18,1 |

*Chaîne TLS* = certificat serveur + intermédiaire, tels qu'envoyés pendant le
handshake. *Auth. TLS* = chaîne TLS + signature CertificateVerify.

Les quatre chaînes sont acceptées par TrustChain et par `openssl verify`.
Un certificat ML-DSA pèse 8 à 15 fois plus qu'un certificat ECDSA. La
signature, et non la clé, domine : chaque certificat en porte une. Avec
ML-DSA-44, l'authentification d'un handshake dépasse 10 ko, contre 1 ko en
ECDSA. Elle ne tient plus dans la fenêtre de congestion initiale de TCP
(10 segments, environ 14 ko) dès ML-DSA-65, ce qui coûte un aller-retour
réseau. Les signatures sont, en revanche, aussi rapides qu'en ECDSA (de
l'ordre de 0,1 à 0,3 ms ici).
