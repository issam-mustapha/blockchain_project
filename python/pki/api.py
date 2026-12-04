"""API publique du module PKI, appelée par la couche d'intégration."""
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from .config import HASH_ALGORITHM, SIGNATURE_ALGORITHM
from .identity import load_author_identity, validate_author_id
from .keys import public_key_to_pem
from .signing import sign_document
from .verification import verify_payload


def pki_sign(file_path: str, author_id: str, password: str | None = None, data_dir=None) -> dict:
    """Signe un document et retourne le JSON commun.

    Champs requis par le Membre A : document_hash, author_id, public_key,
    digital_signature, certificate. Deux champs informatifs sont ajoutés
    (ignorés par la blockchain) : signature_algorithm et signed_data.
    """
    validate_author_id(author_id)
    if not Path(file_path).is_file():
        raise FileNotFoundError(f"Document introuvable : {file_path}")
    private_key, public_key, cert = load_author_identity(author_id, data_dir, password)
    document_hash, signature_b64 = sign_document(file_path, private_key)
    return {
        "document_hash": document_hash,
        "author_id": author_id,
        "public_key": public_key_to_pem(public_key),
        "digital_signature": signature_b64,
        "certificate": cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        "signature_algorithm": SIGNATURE_ALGORITHM,
        "signed_data": f"{HASH_ALGORITHM} digest (32 raw bytes) of the file",
    }


def pki_verify(payload: dict, file_path: str | None = None, data_dir=None, now=None) -> dict:
    """Vérifie signature + certificat (+ intégrité du fichier si `file_path`).

    Retourne {"valid": bool, "reason": str, "code": str, "author_id": str|None, "checks": {...}}.
    """
    return verify_payload(payload, file_path=file_path, data_dir=data_dir, now=now)


# ───── Conservation du JSON commun : <document>.pki.json à côté du document ─────
def payload_path_for(file_path) -> Path:
    p = Path(file_path)
    return p.with_name(p.name + ".pki.json")


def save_payload(file_path, payload: dict) -> Path:
    path = payload_path_for(file_path)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def load_payload(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))
