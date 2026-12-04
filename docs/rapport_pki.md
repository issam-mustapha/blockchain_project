# Rapport : fonctionnement de la PKI (Membre B)
**Projet :** gestion décentralisée des droits d'auteur et preuve d'antériorité

## 1. Rôle de la PKI dans le projet
La blockchain (Membre A) répond à « ce hash a-t-il été enregistré, quand, par quelle adresse ? ». La PKI répond à **« qui est l'auteur, et le document est-il celui qui a été signé ? »**. Les deux preuves sont complémentaires : la blockchain donne la **date**, la PKI donne l'**identité** et l'**intégrité**.

## 2. Concepts
- **Cryptographie asymétrique** : une paire de clés mathématiquement liées. La **clé privée** (secrète) signe ; la **clé publique** (diffusable) vérifie. Ici : **RSA 3072 bits**.
- **SHA-256** : empreinte de 256 bits ; modifier un seul bit du document change complètement le résultat. Calculée sur les **octets bruts** du fichier, affichée en 64 caractères hexadécimaux minuscules (identique au Membre A).
- **Signature numérique** : on signe l'empreinte (et non le document entier) avec la clé privée. Algorithme **RSA-PSS** (MGF1-SHA-256, sel aléatoire de 32 octets) : deux signatures du même document diffèrent, mais toutes deux sont valides.
- **Certificat X.509** : document signé par une autorité qui **lie une identité (le CN = `author_id`) à une clé publique**, avec une période de validité et des usages autorisés.
- **PKI** : l'ensemble CA + certificats + règles de validation + révocation.

## 3. Architecture du module (`python/pki/`)
| Fichier | Rôle |
|---|---|
| `keys.py` | génération RSA, stockage de la clé privée (droits 0600, chiffrement optionnel par mot de passe) |
| `ca.py` | CA racine auto-signée, émission des certificats, révocation par **CRL signée** |
| `identity.py` | identité numérique de l'auteur : clés + certificat, validation de `author_id` |
| `integrity.py` | SHA-256 des fichiers, normalisation et comparaison des hashes |
| `signing.py` | signature RSA-PSS du condensé |
| `verification.py` | tous les contrôles de validation |
| `api.py` | `pki_sign`, `pki_verify`, conservation du JSON (`<document>.pki.json`) |

## 4. Fonctionnement
**Création de l'identité** : `init-ca` crée la CA ; `create-author AUTHOR_001` génère la paire RSA de l'auteur et un certificat signé par la CA (CN = `AUTHOR_001`, usage : signature et non-répudiation, `CA:FALSE`).

**Signature** (`pki_sign`) : SHA-256 du fichier, signature du condensé avec la clé privée, production du JSON commun (`document_hash`, `author_id`, `public_key`, `digital_signature`, `certificate`). La clé privée ne quitte jamais le poste de l'auteur.

**Vérification** (`pki_verify`) : neuf contrôles indépendants, tous rapportés :
1. JSON bien formé ; 2. certificat émis par la CA de confiance ; 3. période de validité ; 4. non-révocation (CRL signée par la CA) ; 5. usage du certificat ; 6. clé publique fournie = clé du certificat ; 7. `author_id` = CN du certificat ; 8. signature valide (avec la clé du **certificat**) ; 9. fichier non modifié (recalcul du hash).
Si un contrôle échoue, le document est refusé et le motif est précis (`BAD_SIGNATURE`, `DOCUMENT_MODIFIED`, `CERT_REVOKED`, ...).

## 5. Menaces détectées (couvertes par les tests)
| Attaque | Détection |
|---|---|
| Document modifié (même 1 bit) | hash différent : `DOCUMENT_MODIFIED` |
| Hash ou signature falsifiés dans le JSON | `BAD_SIGNATURE` |
| `author_id` changé (usurpation) | `AUTHOR_MISMATCH` |
| Clé publique substituée | `KEY_MISMATCH` |
| Certificat d'une fausse CA | `UNTRUSTED_CERT` |
| Certificat expiré / révoqué | `CERT_EXPIRED` / `CERT_REVOKED` |
| CRL falsifiée | `CRL_INVALID` |
| `author_id` malveillant (`../`) | rejeté à la validation (le nom sert de dossier) |

## 6. Intégration avec la blockchain
Seuls `document_hash` et `author_id` sont envoyés au contrat ; clé publique, signature et certificat restent côté PKI. `integration.py protect` valide d'abord par la PKI, puis enregistre : **un document refusé par la PKI n'atteint jamais la blockchain**. `integration.py check` fusionne les deux résultats selon le tableau de décision du guide (preuve complète / antériorité sans auteur authentifié / signé non horodaté / aucune preuve / alerte d'incohérence d'`author_id`).

## 7. Limites
- La CA est **locale et unique** (projet pédagogique) : en production, il faudrait une CA reconnue et un hébergement de la CRL (ou OCSP) ; la CRL n'est ici vérifiée que localement.
- Le certificat prouve qu'une clé appartient à un `author_id` **selon la CA du projet**, pas une identité juridique.
- La sécurité repose sur la protection de la clé privée (chiffrement par mot de passe recommandé : `--protect-key`).
- Le document n'est jamais stocké ; seul son hash est publié. La PKI ne prouve pas la date de création : c'est le rôle de la blockchain, qui elle-même ne prouve pas la paternité d'un hash enregistré en premier par un tiers.

## 8. Tests
`python -m pytest` dans `python/` : 48 tests (hash, clés, certificats, signature, toutes les attaques ci-dessus, tableau de décision, intégration de bout en bout sur le bytecode réel du contrat).
