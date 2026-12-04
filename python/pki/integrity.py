"""Intégrité des documents : SHA-256 sur les octets bruts du fichier.

Règle commune avec le Membre A : SHA-256 sur les octets bruts, résultat en
64 caractères hexadécimaux minuscules (préfixe 0x accepté en entrée).
"""
import hashlib
import hmac
import re

_HEX64 = re.compile(r"[0-9a-f]{64}")


def sha256_file_bytes(path) -> bytes:
    """SHA-256 d'un fichier (lecture par blocs). Retourne 32 octets."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.digest()


def sha256_file_hex(path) -> str:
    """SHA-256 d'un fichier en 64 caractères hexadécimaux minuscules."""
    return sha256_file_bytes(path).hex()


def normalize_hash(value) -> str:
    """Valide et normalise un hash : retire 0x, passe en minuscules.

    Lève ValueError si le format n'est pas 64 caractères hexadécimaux.
    """
    if not isinstance(value, str):
        raise ValueError("document_hash doit être une chaîne de caractères")
    v = value.strip()
    if v[:2].lower() == "0x":
        v = v[2:]
    v = v.lower()
    if not _HEX64.fullmatch(v):
        raise ValueError("document_hash invalide (64 caractères hexadécimaux attendus)")
    return v


def file_matches_hash(path, expected_hex: str) -> bool:
    """Compare le hash actuel du fichier au hash attendu (temps constant)."""
    actual = sha256_file_hex(path)
    return hmac.compare_digest(actual, normalize_hash(expected_hex))
