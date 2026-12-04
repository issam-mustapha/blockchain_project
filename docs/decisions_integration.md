# Décisions d'intégration (réponses au guide §13)

| # | Question | Décision |
|---|---|---|
| 1 | Que signe-t-on ? | Le **condensé SHA-256 (32 octets bruts) du fichier** : exactement l'empreinte enregistrée on-chain. Algorithme : **RSA-PSS**, MGF1(SHA-256), sel 32 octets, clé **RSA 3072**. |
| 2 | Contenu de `author_id` | Le **Common Name (CN) du certificat X.509**. Format : 1–64 caractères `[A-Za-z0-9_.-]` (compatible avec la limite de 64 du contrat). |
| 3 | Forme du module | Fonctions Python importables **et** CLI : `pki_sign(file_path, author_id)`, `pki_verify(payload, file_path=None)` dans le paquet `python/pki/`. |
| 4 | Conservation du JSON commun | Fichier **`<document>.pki.json`** à côté du document (retrouvé automatiquement par `integration.py check`). |
| 5 | Format du hash | Hexadécimal **minuscule de 64 caractères** sur les octets bruts ; `0x` accepté en entrée. **Validé.** |
| 6 | Certificat expiré ou révoqué | **Refus** : `pki_verify` retourne `valid: False` (`CERT_EXPIRED` / `CERT_REVOKED`), donc **rien n'est enregistré** par `protect`. Révocation par CRL signée par la CA. |
| 7 | Script d'intégration | `python/integration.py` (`protect_document`, `check_document`, `merge_results` = tableau §7.3). À relire ensemble. |

Champs du JSON commun : les 5 champs convenus + 2 champs informatifs (`signature_algorithm`, `signed_data`) ignorés par `register_from_payload`.
`pki_verify` retourne `{"valid", "code", "reason", "author_id", "checks": {...}}` ; `author_id` = CN du certificat, comparé à l'`author_id` on-chain pour l'alerte d'usurpation.
