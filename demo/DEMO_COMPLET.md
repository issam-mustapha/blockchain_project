# Scénario de démonstration complet (Blockchain + PKI)

Prérequis : `npx hardhat node` (terminal 1) et `npx hardhat run scripts/deploy.js --network localhost` (terminal 2).
Terminal 3 : `cd python` puis activer le venv.

| # | Action | Commande | Ce que ça démontre |
|---|---|---|---|
| 1 | Préparer la PKI | `python -m pki init-ca` puis `python -m pki create-author AUTHOR_001` | CA, paire RSA 3072, certificat X.509 (CN = author_id) |
| 2 | Protéger | `python integration.py protect ../demo/document_test.txt AUTHOR_001` | La PKI signe et valide **avant** l'envoi ; seuls hash + author_id partent on-chain |
| 3 | Vérifier | `python integration.py check ../demo/document_test.txt` | **PREUVE COMPLETE** : date (blockchain) + identité et intégrité (PKI) |
| 4 | Doublon | relancer l'étape 2 | Refus : la date d'origine est conservée |
| 5 | Modifier | `echo "Rapport de projet - version 2" > ../demo/document_test.txt` | Un seul changement suffit |
| 6 | Revérifier | `python integration.py check ../demo/document_test.txt` | Hash inconnu de la blockchain **et** signature/hash invalide : deux mécanismes indépendants détectent l'altération |
| 7 | Document signé, non enregistré | `python -m pki sign <autre_fichier> AUTHOR_001` puis `python integration.py check <autre_fichier>` | « Signé mais non horodaté » |
| 8 | Enregistrement anonyme | `python proof_client.py register <fichier> ANON` puis `python integration.py check <fichier>` | « Antériorité prouvée mais auteur non authentifié » |
| 9 | Révocation | `python -m pki revoke AUTHOR_001` puis `python -m pki verify <fichier signé>` | Certificat révoqué : refusé |
| 10 | Hors blockchain | `python -m pki demo` | 9 étapes PKI : falsification de hash, de signature, usurpation, CA inconnue, révocation |

Rappel (à dire à l'oral) : la blockchain prouve qu'un hash a été enregistré par une adresse **au plus tard** à la date du bloc ; la PKI prouve **qui** a signé et que le document est intact. Ni l'une ni l'autre ne prouve la date réelle de création ni la paternité absolue.
