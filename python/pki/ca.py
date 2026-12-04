"""Autorité de certification (CA) locale : certificat racine, émission, révocation (CRL)."""
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID

from .config import (
    AUTHOR_CERT_VALID_DAYS,
    CA_CERT_VALID_DAYS,
    CA_COMMON_NAME,
    DEFAULT_ORGANIZATION,
    RSA_KEY_SIZE,
    get_data_dir,
)
from .keys import generate_rsa_keypair, load_private_key, save_private_key

CLOCK_SKEW = timedelta(minutes=1)


def ca_dir(data_dir=None) -> Path:
    return get_data_dir(data_dir) / "ca"


def ca_paths(data_dir=None) -> dict:
    d = ca_dir(data_dir)
    return {"key": d / "ca_key.pem", "cert": d / "ca_cert.pem", "crl": d / "crl.pem"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _write_pem(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


# ───────────────────────── CA racine ─────────────────────────
def create_root_ca(
    data_dir=None,
    common_name: str = CA_COMMON_NAME,
    organization: str = DEFAULT_ORGANIZATION,
    valid_days: int = CA_CERT_VALID_DAYS,
    password: str | None = None,
    key_size: int = RSA_KEY_SIZE,
    overwrite: bool = False,
):
    """Crée la CA racine auto-signée et une CRL vide. Retourne (clé, certificat)."""
    paths = ca_paths(data_dir)
    if paths["cert"].exists() and not overwrite:
        raise FileExistsError(f"Une CA existe déjà dans {paths['cert'].parent}")
    key, pub = generate_rsa_keypair(key_size)
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
        ]
    )
    now = _now()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(pub)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - CLOCK_SKEW)
        .not_valid_after(now + timedelta(days=valid_days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
        .sign(key, hashes.SHA256())
    )
    save_private_key(key, paths["key"], password)
    _write_pem(paths["cert"], cert.public_bytes(serialization.Encoding.PEM))
    _write_crl(key, cert, [], data_dir)
    return key, cert


def load_ca_certificate(data_dir=None) -> x509.Certificate:
    path = ca_paths(data_dir)["cert"]
    if not path.exists():
        raise FileNotFoundError("Aucune CA trouvée : lancez d'abord « init-ca ».")
    return x509.load_pem_x509_certificate(path.read_bytes())


def load_ca(data_dir=None, password: str | None = None):
    """Charge (clé privée, certificat) de la CA."""
    paths = ca_paths(data_dir)
    return load_private_key(paths["key"], password), load_ca_certificate(data_dir)


# ───────────────────── Certificat d'auteur ─────────────────────
def issue_author_certificate(
    ca_key,
    ca_cert: x509.Certificate,
    author_id: str,
    public_key,
    organization: str = DEFAULT_ORGANIZATION,
    email: str | None = None,
    valid_days: int = AUTHOR_CERT_VALID_DAYS,
    not_before: datetime | None = None,
) -> x509.Certificate:
    """Émet un certificat X.509 qui lie `author_id` (CN) à la clé publique."""
    start = not_before or (_now() - CLOCK_SKEW)
    builder = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.COMMON_NAME, author_id),
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
                ]
            )
        )
        .issuer_name(ca_cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + timedelta(days=valid_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=True, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()),
            critical=False,
        )
    )
    if email:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.RFC822Name(email)]), critical=False
        )
    return builder.sign(ca_key, hashes.SHA256())


# ───────────────────── Révocation (CRL signée) ─────────────────────
def _write_crl(ca_key, ca_cert, revoked_entries, data_dir=None, now=None) -> None:
    now = now or _now()
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now - CLOCK_SKEW)
        .next_update(now + timedelta(days=30))
    )
    for entry in revoked_entries:
        builder = builder.add_revoked_certificate(entry)
    crl = builder.sign(ca_key, hashes.SHA256())
    _write_pem(ca_paths(data_dir)["crl"], crl.public_bytes(serialization.Encoding.PEM))


def load_crl(data_dir=None):
    """Charge la CRL de la CA ; None si absente."""
    path = ca_paths(data_dir)["crl"]
    if not path.exists():
        return None
    return x509.load_pem_x509_crl(path.read_bytes())


def revoke_certificate(
    serial_number: int,
    ca_key,
    ca_cert: x509.Certificate,
    data_dir=None,
    reason: x509.ReasonFlags = x509.ReasonFlags.key_compromise,
    now: datetime | None = None,
) -> None:
    """Ajoute un certificat à la CRL (qui est ré-émise et re-signée par la CA)."""
    now = now or _now()
    existing = list(load_crl(data_dir) or [])
    if any(r.serial_number == serial_number for r in existing):
        return
    entry = (
        x509.RevokedCertificateBuilder()
        .serial_number(serial_number)
        .revocation_date(now)
        .add_extension(x509.CRLReason(reason), critical=False)
        .build()
    )
    _write_crl(ca_key, ca_cert, existing + [entry], data_dir, now)


def is_revoked(cert: x509.Certificate, ca_cert: x509.Certificate, data_dir=None):
    """Retourne (revoqué: bool, crl_valide: bool).

    La CRL n'est prise en compte que si sa signature est celle de la CA.
    """
    crl = load_crl(data_dir)
    if crl is None:
        return False, True
    if not crl.is_signature_valid(ca_cert.public_key()):
        return False, False
    return crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None, True
