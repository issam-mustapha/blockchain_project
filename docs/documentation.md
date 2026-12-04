# Preuve d'antériorité par Blockchain - partie Blockchain (Membre A)

## 1. Introduction à la Blockchain
Registre distribué, en ajout seul, dont les blocs sont chaînés par leur hash. Ethereum ajoute les smart contracts : programmes exécutés de façon déterministe par tous les nœuds. Écrire coûte du gas, lire est gratuit.

## 2. Problématique
Prouver qu'un contenu numérique existait à une date donnée est difficile sans tiers de confiance. Les dates de fichiers sont modifiables.

## 3. Solution proposée
Enregistrer sur Ethereum l'empreinte SHA-256 du document, associée à l'adresse de l'enregistreur et à l'horodatage du bloc. Le document n'est jamais publié.

## 4. Architecture
Off-chain (Python) : document -> SHA-256 -> hash de 32 octets -> transaction signée (Web3.py).
On-chain (Solidity) : ProofOfExistence.sol : validation, anti-doublon, stockage, événement.
Le fichier ne quitte jamais l'utilisateur : seule l'empreinte de 32 octets est publiée.

## 5. Technologies
Solidity 0.8.24, Ethereum (réseau local Hardhat), Remix IDE, Hardhat 2, ethers v6 (tests), Python 3 + Web3.py 7, MetaMask (optionnel).

## 6. Fonctionnement du Smart Contract
Par preuve : authorId, owner (msg.sender), timestamp (block.timestamp). Clé : hash bytes32. Aucune modification ni suppression possible.

## 7. Fonctions
| Fonction | Type | Rôle |
|---|---|---|
| registerProof(bytes32,string) | écriture | enregistre la preuve |
| verifyProof(bytes32) | lecture | renvoie auteur, adresse, date ou revert |
| proofExists(bytes32) | lecture | booléen d'existence |
| totalProofs() | lecture | nombre de preuves |

Événement : ProofRegistered(documentHash, owner, authorId, timestamp)
Erreurs : EmptyHash, EmptyAuthorId, AuthorIdTooLong, AlreadyRegistered, ProofNotFound

## 8. Tests effectués
[Coller ici la sortie réelle de `npx hardhat test`]

## 9. Résultats obtenus
[Coller ici vos captures : tests, enregistrement, vérification, doublon refusé, hash modifié sans preuve]

## 10. Intégration avec le module PKI (Membre B)
Le contrat ne dépend pas de la PKI. Le module PKI valide signature et certificat, puis fournit document_hash et author_id. La couche Python appelle registerProof. À la vérification, on fusionne la réponse de la blockchain (existence, date, adresse) et celle de la PKI (signature, certificat). Aucune clé ni certificat n'est stocké on-chain.

## 11. Limites
- La preuve établit qu'un hash a été enregistré par une adresse au plus tard à une date. Elle ne prouve ni l'identité juridique, ni la paternité, ni la date réelle de création.
- authorId est déclaratif tant que la PKI n'est pas intégrée.
- Front-running possible sur un réseau public. Nul en local.
- Un tiers disposant d'une copie du fichier peut l'enregistrer le premier.
- Timestamp de bloc : tolérance de quelques secondes, fixé par le validateur.
- Un hash de document connu peut être testé par n'importe qui.
- Sur un réseau local, la preuve n'a pas de valeur probante réelle.

## 12. Perspectives
Commit-reveal, champ metadataHash (empreinte du JSON PKI) dans une v2, testnet Sepolia, interface web React + ethers, preuves par lot (arbre de Merkle).
