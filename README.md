# blockchain-proof - Preuve d'antériorité (Membre A : Blockchain + Membre B : PKI)

Système de preuve d'antériorité : enregistrement du SHA-256 d'un document sur Ethereum (Membre A), authentifié par une PKI (Membre B).

## Structure
```
blockchain-proof/
├── contracts/ProofOfExistence.sol   Smart Contract
├── test/ProofOfExistence.test.js    Tests Hardhat
├── scripts/deploy.js                Déploiement + export ABI
├── python/proof_client.py           Client Web3.py (CLI)
├── python/pki/                      [Membre B] PKI : CA, certificats X.509, signature, vérification
├── python/integration.py            [A+B] protect / check : blockchain + PKI
├── python/tests/                    [Membre B] tests pytest (PKI, intégration, E2E)
├── python/requirements.txt
├── demo/                            Fichiers et scénario de démo
├── docs/documentation.md            Documentation technique blockchain (A)
├── docs/rapport_pki.md              [Membre B] Rapport : fonctionnement de la PKI
├── docs/decisions_integration.md    [Membre B] Réponses aux questions du guide §13
├── hardhat.config.js
└── package.json
```

## Installation
```bash
npm install
cd python && python -m venv venv
source venv/bin/activate          # Windows : venv\Scripts\activate
pip install -r requirements.txt
cd ..
```

## Utilisation
```bash
npx hardhat compile
npx hardhat test                                   # tests
npx hardhat node                                   # terminal 1 (laisser ouvert)
npx hardhat run scripts/deploy.js --network localhost   # terminal 2
cd python && python proof_client.py --help         # terminal 3
```
Voir `demo/DEMO.md` pour le scénario complet.

## Interface avec la PKI (Membre B)
Le contrat prend uniquement `document_hash` et `author_id`. `blockchain_address` et `timestamp` sont produits par la chaîne. `public_key`, `digital_signature` et `certificate` ne vont jamais on-chain. Voir `python/proof_client.py` fonction `register_from_payload`.

## Remix
Collez `contracts/ProofOfExistence.sol` dans https://remix.ethereum.org, compilateur 0.8.24, environnement Remix VM, Deploy.

## Partie PKI (Membre B)
Prérequis : Python 3.11+. `pip install -r python/requirements.txt` (déjà fait si le venv est actif).

```bash
cd python
python -m pki init-ca                            # CA racine locale (python/pki_data/)
python -m pki create-author AUTHOR_001           # clés RSA 3072 + certificat X.509 (CN = AUTHOR_001)
python -m pki sign ../demo/document_test.txt AUTHOR_001     # écrit document_test.txt.pki.json
python -m pki verify ../demo/document_test.txt              # signature + certificat + intégrité
python -m pki revoke AUTHOR_001                  # révocation (CRL signée par la CA)
python -m pki demo                               # scénario complet hors blockchain (données temporaires)
python -m pytest                                 # 45 tests (+3 de bout en bout après « npx hardhat compile » et pip install "web3[tester]")
```
Options utiles : `--protect-key` (chiffre la clé privée par mot de passe ; variable `PKI_KEY_PASSWORD` pour l'automatisation), `--data-dir`.
`python/pki_data/` contient les clés privées : **jamais versionné** (déjà dans `.gitignore`).

## Blockchain + PKI ensemble
Avec `hardhat node` lancé et le contrat déployé (voir Utilisation) :
```bash
cd python
python integration.py protect ../demo/document_test.txt AUTHOR_001   # PKI valide, puis enregistre on-chain
python integration.py check   ../demo/document_test.txt              # fusion blockchain + PKI (tableau §7.3)
```
Voir `demo/DEMO_COMPLET.md` pour le scénario de soutenance.
