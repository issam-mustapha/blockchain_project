"""Cryptographie asymétrique : génération, stockage et chargement de clés RSA."""
import getpass
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from .config import PASSWORD_ENV, RSA_KEY_SIZE


class KeyPasswordError(Exception):
    """Mot de passe de clé privée manquant ou incorrect."""


def generate_rsa_keypair(key_size: int = RSA_KEY_SIZE):
    """Génère une paire RSA (exposant public 65537). Minimum 2048 bits."""
    if key_size < 2048:
        raise ValueError("Taille de clé RSA insuffisante (minimum 2048 bits)")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    return private_key, private_key.public_key()


def private_key_to_pem(private_key, password: str | None = None) -> bytes:
    """Sérialise en PKCS#8 PEM, chiffrée si un mot de passe est fourni."""
    enc = (
        serialization.BestAvailableEncryption(password.encode("utf-8"))
        if password
        else serialization.NoEncryption()
    )
    return private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc
    )


def public_key_to_pem(public_key) -> str:
    return public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")


def load_public_key_pem(pem: str):
    return serialization.load_pem_public_key(pem.encode("ascii"))


def save_private_key(private_key, path, password: str | None = None) -> Path:
    """Écrit la clé privée avec des droits restreints (0600 sur Unix)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = private_key_to_pem(private_key, password)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return path


def _load(data: bytes, pwd: str | None):
    return serialization.load_pem_private_key(data, password=pwd.encode("utf-8") if pwd else None)


def load_private_key(path, password: str | None = None):
    """Charge une clé privée PEM.

    Mot de passe : argument, sinon variable d'environnement PKI_KEY_PASSWORD,
    sinon saisie interactive si la clé est chiffrée et qu'un terminal est disponible.
    """
    path = Path(path)
    data = path.read_bytes()
    pwd = password if password is not None else os.environ.get(PASSWORD_ENV)
    try:
        return _load(data, pwd)
    except TypeError as exc:
        if "not encrypted" in str(exc):  # mot de passe donné mais clé non chiffrée
            return _load(data, None)
        if sys.stdin is not None and sys.stdin.isatty():
            pwd = getpass.getpass(f"Mot de passe de la clé privée ({path.name}) : ")
            try:
                return _load(data, pwd)
            except (ValueError, TypeError) as exc2:
                raise KeyPasswordError("Mot de passe incorrect.") from exc2
        raise KeyPasswordError(
            f"La clé {path.name} est chiffrée : fournissez le mot de passe "
            f"(argument ou variable {PASSWORD_ENV})."
        ) from exc
    except ValueError as exc:
        raise KeyPasswordError("Mot de passe incorrect ou clé invalide.") from exc
