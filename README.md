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
python scripts/gen_pki.py           # génère la hiérarchie dans ./pki_out
python -m pytest                    # lance les tests
```

## Arborescence

```
trustchain/        code du projet
  pki.py           hierarchie : racine, intermédiaire, certificats serveur et client
scripts/           scripts en ligne de commande
tests/             tests pytest
```
