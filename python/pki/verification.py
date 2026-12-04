"""Vérification : certificat (chaîne, validité, révocation, usage), signature, intégrité.

`verify_payload` ne lève jamais d'exception sur une entrée invalide : elle retourne
{"valid": False, "code": ..., "reason": ...} avec le détail de chaque contrôle.
"""
import base64
import binascii
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from .ca import is_revoked, load_ca_certificate
from .identity import certificate_common_name
from .integrity import file_matches_hash, normalize_hash
from .keys import load_public_key_pem
from .signing import verify_digest_signature

REQUIRED_FIELDS = ("document_hash", "author_id", "public_key", "digital_signature", "certificate")


def _spki(public_key) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def verify_payload(payload, file_path=None, data_dir=None, now: datetime | None = None) -> dict:
    """Vérifie un JSON commun. Si `file_path` est fourni, contrôle aussi l'intégrité du fichier."""
    now = now or datetime.now(timezone.utc)
    checks: dict = {}
    failures: list = []  # (code, message), dans l'ordre des contrôles
    result = {
        "valid": False, "code": "MALFORMED", "reason": "", "author_id": None,
        "serial": None, "not_after": None, "checks": checks,
    }

    def passed(name):
        checks[name] = True

    def failed(name, code, message):
        checks[name] = False
        failures.append((code, message))

    def finish():
        if failures:
            result["code"], result["reason"] = failures[0]
            result["valid"] = False
        else:
            result.update(valid=True, code="OK", reason="OK : signature, certificat et intégrité valides.")
        return result

    def abort(code, message, name="format_json_pki"):
        failed(name, code, message)
        return finish()

    # 1) Format du JSON
    if not isinstance(payload, dict):
        return abort("MALFORMED", "Le JSON PKI doit être un objet.")
    missing = [f for f in REQUIRED_FIELDS if not isinstance(payload.get(f), str) or not payload.get(f)]
    if missing:
        return abort("MALFORMED", "Champ(s) manquant(s) ou invalide(s) : " + ", ".join(missing))
    try:
        doc_hash = normalize_hash(payload["document_hash"])
        digest = bytes.fromhex(doc_hash)
        signature = base64.b64decode(payload["digital_signature"], validate=True)
    except (ValueError, binascii.Error) as exc:
        return abort("MALFORMED", f"Format invalide : {exc}")
    try:
        cert = x509.load_pem_x509_certificate(payload["certificate"].encode("utf-8"))
    except ValueError:
        return abort("MALFORMED", "Certificat X.509 illisible (PEM attendu).")
    passed("format_json_pki")

    result["author_id"] = certificate_common_name(cert)
    result["serial"] = format(cert.serial_number, "x")
    result["not_after"] = cert.not_valid_after_utc.isoformat()

    # 2) Certificat émis par la CA de confiance
    try:
        ca_cert = load_ca_certificate(data_dir)
    except FileNotFoundError as exc:
        return abort("NO_TRUST_ANCHOR", str(exc), "certificat_emis_par_ca_de_confiance")
    try:
        cert.verify_directly_issued_by(ca_cert)
        if not (ca_cert.not_valid_before_utc <= now <= ca_cert.not_valid_after_utc):
            raise ValueError("CA expirée")
        passed("certificat_emis_par_ca_de_confiance")
    except Exception:  # signature invalide, émetteur différent, CA expirée...
        failed("certificat_emis_par_ca_de_confiance", "UNTRUSTED_CERT",
               "Certificat non émis par la CA de confiance.")

    # 3) Période de validité
    if cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
        passed("certificat_dans_sa_periode_de_validite")
    else:
        failed("certificat_dans_sa_periode_de_validite", "CERT_EXPIRED",
               "Certificat expiré ou pas encore valide (valide jusqu'au "
               f"{cert.not_valid_after_utc:%Y-%m-%d}).")

    # 4) Révocation (CRL signée par la CA)
    revoked, crl_ok = is_revoked(cert, ca_cert, data_dir)
    if not crl_ok:
        failed("certificat_non_revoque", "CRL_INVALID", "CRL non signée par la CA : révocation invérifiable.")
    elif revoked:
        failed("certificat_non_revoque", "CERT_REVOKED", "Certificat révoqué par la CA.")
    else:
        passed("certificat_non_revoque")

    # 5) Usage du certificat (certificat d'utilisateur final, signature autorisée)
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if bc.ca or not ku.digital_signature:
            raise ValueError
        passed("usage_du_certificat_signature")
    except (x509.ExtensionNotFound, ValueError):
        failed("usage_du_certificat_signature", "BAD_CERT_USAGE",
               "Le certificat n'est pas un certificat d'auteur autorisé à signer.")

    # 6) La clé publique fournie est bien celle du certificat
    cert_key = cert.public_key()
    try:
        if _spki(load_public_key_pem(payload["public_key"])) != _spki(cert_key):
            raise ValueError
        passed("cle_publique_conforme_au_certificat")
    except (ValueError, TypeError):
        failed("cle_publique_conforme_au_certificat", "KEY_MISMATCH",
               "La clé publique fournie ne correspond pas à celle du certificat.")

    # 7) author_id == CN du certificat
    if payload["author_id"] == result["author_id"]:
        passed("author_id_conforme_au_cn_du_certificat")
    else:
        failed("author_id_conforme_au_cn_du_certificat", "AUTHOR_MISMATCH",
               f"author_id « {payload['author_id']} » différent du CN du certificat « {result['author_id']} ».")

    # 8) Signature du condensé, avec la clé publique du certificat
    if isinstance(cert_key, rsa.RSAPublicKey) and verify_digest_signature(cert_key, digest, signature):
        passed("signature_valide")
    else:
        failed("signature_valide", "BAD_SIGNATURE", "Signature invalide pour ce document_hash.")

    # 9) Intégrité du fichier (si fourni)
    if file_path is not None:
        try:
            intact = file_matches_hash(file_path, doc_hash)
        except OSError as exc:
            failed("document_non_modifie", "FILE_ERROR", f"Fichier illisible : {exc}")
        else:
            if intact:
                passed("document_non_modifie")
            else:
                failed("document_non_modifie", "DOCUMENT_MODIFIED",
                       "Le document a été modifié : son hash ne correspond plus à celui signé.")
    return finish()
