# Scénario de démonstration

Terminal 1 : `npx hardhat node`  (laisser ouvert)
Terminal 2 : `npx hardhat run scripts/deploy.js --network localhost`
Terminal 3 : `cd python && source venv/bin/activate`  (Windows : `venv\Scripts\activate`)

| # | Action | Commande | Ce que ça démontre |
|---|---|---|---|
| 1 | Document | `cat ../demo/document_test.txt` | L'œuvre reste chez l'utilisateur |
| 2 | Hash | `python proof_client.py hash ../demo/document_test.txt` | Calcul off-chain (SHA-256) |
| 3 | Enregistrer | `python proof_client.py register ../demo/document_test.txt AUTHOR_001` | Transaction on-chain, bloc, horodatage |
| 4 | Vérifier | `python proof_client.py verify ../demo/document_test.txt` | Preuve retrouvée : auteur, adresse, date |
| 5 | Doublon | relancer l'étape 3 | Refus explicite, date d'origine conservée |
| 6 | Modifier | `echo "Rapport de projet - version 2" > ../demo/document_test.txt` | Un seul changement suffit |
| 7 | Nouveau hash | `python proof_client.py hash ../demo/document_test.txt` | Hash totalement différent |
| 8 | Vérifier | `python proof_client.py verify ../demo/document_test.txt` | AUCUNE PREUVE : altération détectée |
| 9 | Historique | `python proof_client.py history` | Journal des événements |
| 10 | JSON PKI | `python proof_client.py register-json ../demo/payload.json` | Format commun accepté, seuls hash et auteur utilisés |

Conclusion : la blockchain prouve que ce hash a été enregistré par cette adresse
au plus tard à cette date. Elle ne prouve ni l'identité juridique de l'auteur,
ni la date réelle de création.
