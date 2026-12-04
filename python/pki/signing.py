"""Signature numérique du document.

Donnée signée (documentée pour la reproductibilité, cf. guide §5.2) :
    le condensé SHA-256 (32 octets bruts) des octets du fichier.
Algorithme : RSA-PSS, MGF1(SHA-256), sel de 32 octets.
Il s'agit exactement de l'empreinte enregistrée sur la blockchain.
"""
import base64

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, utils

from .integrity import sha256_file_bytes

_SALT_LENGTH = hashes.SHA256().digest_size  # 32


def _pss():
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=_SALT_LENGTH)


def sign_digest(private_key, digest: bytes) -> bytes:
    """Signe un condensé SHA-256 déjà calculé (32 octets)."""
    if len(digest) != 32:
        raise ValueError("Le condensé SHA-256 doit faire 32 octets.")
    return private_key.sign(digest, _pss(), utils.Prehashed(hashes.SHA256()))


def verify_digest_signature(public_key, digest: bytes, signature: bytes) -> bool:
    """Vérifie la signature d'un condensé. Retourne False si invalide."""
    from cryptography.exceptions import InvalidSignature

    try:
        public_key.verify(signature, digest, _pss(), utils.Prehashed(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def sign_document(file_path, private_key):
    """Hache le fichier puis signe le condensé. Retourne (hash_hex, signature_base64)."""
    digest = sha256_file_bytes(file_path)
    signature = sign_digest(private_key, digest)
    return digest.hex(), base64.b64encode(signature).decode("ascii")
