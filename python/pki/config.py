"""Configuration et constantes du module PKI."""
import os
from pathlib import Path

# Dossier des données PKI (clés privées, certificats, CRL). Jamais versionné.
# Surchargeable avec la variable d'environnement PKI_DATA_DIR.
DEFAULT_DATA_DIR = Path(__file__).resolve().parent.parent / "pki_data"

RSA_KEY_SIZE = 3072
HASH_ALGORITHM = "SHA-256"
SIGNATURE_ALGORITHM = "RSA-PSS-SHA256"
PASSWORD_ENV = "PKI_KEY_PASSWORD"

CA_COMMON_NAME = "Copyright Proof Root CA"
DEFAULT_ORGANIZATION = "Proof of Existence Project"
AUTHOR_CERT_VALID_DAYS = 365
CA_CERT_VALID_DAYS = 3650


def get_data_dir(data_dir=None) -> Path:
    if data_dir is not None:
        return Path(data_dir)
    env = os.environ.get("PKI_DATA_DIR")
    return Path(env) if env else DEFAULT_DATA_DIR
