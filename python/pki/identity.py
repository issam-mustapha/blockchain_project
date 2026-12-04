"""Identité numérique de l'auteur : paire RSA + certificat X.509 émis par la CA.

Convention (décision d'intégration avec le Membre A) :
    author_id (blockchain) == Common Name (CN) du certificat X.509
"""
import re
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID

from .ca import issue_author_certificate, load_ca
from .config import (
    AUTHOR_CERT_VALID_DAYS,
    DEFAULT_ORGANIZATION,
    RSA_KEY_SIZE,
    get_data_dir,
)
from .keys import generate_rsa_keypair, load_private_key, public_key_to_pem, save_private_key

# 1 à 64 caractères (limite du contrat et du CN X.509). Pas de « / » ni d'espaces :
# l'identifiant sert aussi de nom de dossier (protection contre le path traversal).
_AUTHOR_ID = re.compile(r"[A-Za-z0-9_.-]{1,64}")


def validate_author_id(author_id) -> str:
    if not isinstance(author_id, str) or not _AUTHOR_ID.fullmatch(author_id):
        raise ValueError(
            "author_id invalide : 1 à 64 caractères parmi lettres, chiffres, « _ », « - » et « . »."
        )
    if author_id in (".", ".."):
        raise ValueError("author_id invalide.")
    return author_id


def author_dir(author_id: str, data_dir=None) -> Path:
    return get_data_dir(data_dir) / "authors" / validate_author_id(author_id)


def author_paths(author_id: str, data_dir=None) -> dict:
    d = author_dir(author_id, data_dir)
    return {
        "dir": d,
        "private_key": d / "private_key.pem",
        "public_key": d / "public_key.pem",
        "certificate": d / "certificate.pem",
    }


def create_author_identity(
    author_id: str,
    data_dir=None,
    key_password: str | None = None,
    ca_password: str | None = None,
    organization: str = DEFAULT_ORGANIZATION,
    email: str | None = None,
    valid_days: int = AUTHOR_CERT_VALID_DAYS,
    key_size: int = RSA_KEY_SIZE,
    not_before=None,
    overwrite: bool = False,
) -> dict:
    """Génère la paire RSA de l'auteur et son certificat signé par la CA."""
    paths = author_paths(author_id, data_dir)
    if paths["private_key"].exists() and not overwrite:
        raise FileExistsError(
            f"L'identité « {author_id} » existe déjà (la clé privée n'est jamais écrasée sans --overwrite)."
        )
    ca_key, ca_cert = load_ca(data_dir, ca_password)
    private_key, public_key = generate_rsa_keypair(key_size)
    cert = issue_author_certificate(
        ca_key, ca_cert, author_id, public_key,
        organization=organization, email=email,
        valid_days=valid_days, not_before=not_before,
    )
    save_private_key(private_key, paths["private_key"], key_password)
    paths["public_key"].write_text(public_key_to_pem(public_key), encoding="ascii")
    paths["certificate"].write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return {"author_id": author_id, "paths": paths, "certificate": cert}


def load_author_identity(author_id: str, data_dir=None, password: str | None = None):
    """Retourne (clé privée, clé publique, certificat)."""
    paths = author_paths(author_id, data_dir)
    if not paths["private_key"].exists():
        raise FileNotFoundError(
            f"Identité « {author_id} » introuvable : lancez « create-author {author_id} »."
        )
    private_key = load_private_key(paths["private_key"], password)
    cert = x509.load_pem_x509_certificate(paths["certificate"].read_bytes())
    return private_key, private_key.public_key(), cert


def certificate_common_name(cert: x509.Certificate) -> str | None:
    attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attrs[0].value if attrs else None


def describe_certificate(cert: x509.Certificate) -> dict:
    return {
        "common_name": certificate_common_name(cert),
        "issuer": cert.issuer.rfc4514_string(),
        "serial": format(cert.serial_number, "x"),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
    }
