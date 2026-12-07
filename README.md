# TrustChain
Implémentation d'une PKI (CA racine, intermédiaire, certificats X.509, CRL) et d'un validateur de chaîne de confiance audité en Python, incluant la démonstration et la correction d'une faille de contournement de basicConstraints. Projet de Cryptographie Avancée (Master CDSI - INSA Hauts-de-France)

## Installation

```bash
python -m venv .venv
source .venv/bin/activate           # Windows : .venv\Scripts\activate
pip install -r requirements.txt
```

## Utilisation

```bash
python scripts/gen_pki.py           # génère la hiérarchie et la CRL dans ./pki_out
python scripts/revoke.py pki_out/server.crt   # révoque un certificat, republie la CRL
python -m pytest                    # lance les tests
```

## Arborescence

```
trustchain/        code du projet
  pki.py           Hiérarchie : racine, intermédiaire, certificats serveur et client
  validator.py     Validateur de chaîne de confiance
  crl.py           Révocation : CRL publiée par l'intermédiaire
scripts/           scripts en ligne de commande
tests/             tests pytest
```

## Avancement

- [x] 1. Hiérarchie de certificats (racine hors ligne, intermédiaire, feuilles)
- [ ] 2. Validateur de chaîne (signatures, dates, basicConstraints, pathLen, SAN)
- [x] 3. Révocation par CRL
- [ ] 4. Banc de test de certificats piégés + comparaison avec `openssl verify`
- [ ] 5. Serveur HTTPS local et authentification mutuelle
- [ ] Attaque : certificat final utilisé comme autorité (banque.example)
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
