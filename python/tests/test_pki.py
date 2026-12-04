import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from pki import load_payload, payload_path_for, pki_sign, pki_verify, save_payload
from pki.ca import create_root_ca, load_ca, revoke_certificate
from pki.identity import create_author_identity, validate_author_id
from pki.integrity import normalize_hash, sha256_file_hex
from pki.keys import KeyPasswordError, generate_rsa_keypair, load_private_key, save_private_key


def signed(pki_env, document, author="AUTHOR_001"):
    return pki_sign(str(document), author, data_dir=pki_env)


# ───────── Hash ─────────
def test_sha256_known_vector(tmp_path):
    f = tmp_path / "hello.txt"
    f.write_bytes(b"hello")  # même vecteur que demo/payload.json
    assert sha256_file_hex(f) == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"


def test_hash_is_on_raw_bytes_lowercase_hex(document):
    h = sha256_file_hex(document)
    assert h == hashlib.sha256(document.read_bytes()).hexdigest()
    assert len(h) == 64 and h == h.lower()


def test_normalize_hash():
    h = "AB" * 32
    assert normalize_hash("0x" + h) == h.lower()
    for bad in ["", "xyz", "ab" * 31, 123, None]:
        with pytest.raises(ValueError):
            normalize_hash(bad)


# ───────── Clés et identité ─────────
def test_default_key_size_is_3072(pki_env):
    cert = x509.load_pem_x509_certificate(
        (pki_env / "authors/AUTHOR_001/certificate.pem").read_bytes())
    assert isinstance(cert.public_key(), rsa.RSAPublicKey)
    assert cert.public_key().key_size == 3072


def test_certificate_binds_author_id_to_public_key(pki_env, document):
    p = signed(pki_env, document)
    cert = x509.load_pem_x509_certificate(p["certificate"].encode())
    assert cert.subject.rfc4514_string().startswith("O=") or "CN=AUTHOR_001" in cert.subject.rfc4514_string()
    assert p["author_id"] == "AUTHOR_001"
    assert "BEGIN PUBLIC KEY" in p["public_key"]


def test_private_key_encrypted_roundtrip(tmp_path):
    key, _ = generate_rsa_keypair(2048)
    path = save_private_key(key, tmp_path / "k.pem", "s3cret")
    assert b"ENCRYPTED" in path.read_bytes()
    assert load_private_key(path, "s3cret").private_numbers() == key.private_numbers()
    with pytest.raises(KeyPasswordError):
        load_private_key(path, "mauvais")


def test_key_too_small_rejected():
    with pytest.raises(ValueError):
        generate_rsa_keypair(1024)


@pytest.mark.parametrize("bad", ["", "../x", "a/b", "a b", "x" * 65, "..", "é"])
def test_invalid_author_id_rejected(bad):
    with pytest.raises(ValueError):
        validate_author_id(bad)


def test_private_key_never_overwritten(pki_env):
    with pytest.raises(FileExistsError):
        create_author_identity("AUTHOR_001", pki_env, key_size=2048)


# ───────── Signature / vérification ─────────
def test_valid_signature(pki_env, document):
    p = signed(pki_env, document)
    r = pki_verify(p, file_path=str(document), data_dir=pki_env)
    assert r["valid"] and r["code"] == "OK" and r["author_id"] == "AUTHOR_001"
    assert all(r["checks"].values())


def test_signature_is_non_deterministic_but_both_valid(pki_env, document):
    a, b = signed(pki_env, document), signed(pki_env, document)
    assert a["digital_signature"] != b["digital_signature"]  # PSS : sel aléatoire
    assert pki_verify(a, data_dir=pki_env)["valid"] and pki_verify(b, data_dir=pki_env)["valid"]


def test_modified_document_detected(pki_env, document):
    p = signed(pki_env, document)
    document.write_bytes(b"Rapport de projet - version 2\n")
    r = pki_verify(p, file_path=str(document), data_dir=pki_env)
    assert not r["valid"] and r["code"] == "DOCUMENT_MODIFIED"
    assert r["checks"]["signature_valide"] is True  # la signature d'origine reste valide pour l'ancien hash


def test_single_bit_flip_in_document_detected(pki_env, document):
    p = signed(pki_env, document)
    data = bytearray(document.read_bytes())
    data[0] ^= 0x01
    document.write_bytes(bytes(data))
    assert pki_verify(p, file_path=str(document), data_dir=pki_env)["code"] == "DOCUMENT_MODIFIED"


def test_forged_hash_detected(pki_env, document):
    p = signed(pki_env, document)
    p["document_hash"] = "0" * 63 + "1"
    assert pki_verify(p, data_dir=pki_env)["code"] == "BAD_SIGNATURE"


def test_forged_signature_detected(pki_env, document):
    p = signed(pki_env, document)
    sig = bytearray(base64.b64decode(p["digital_signature"]))
    sig[-1] ^= 0x01
    p["digital_signature"] = base64.b64encode(bytes(sig)).decode()
    assert pki_verify(p, data_dir=pki_env)["code"] == "BAD_SIGNATURE"


def test_author_id_spoofing_detected(pki_env, document):
    p = signed(pki_env, document)
    p["author_id"] = "AUTHOR_999"
    assert pki_verify(p, data_dir=pki_env)["code"] == "AUTHOR_MISMATCH"


def test_substituted_public_key_detected(pki_env, document):
    p = signed(pki_env, document)
    _, other_pub = generate_rsa_keypair(2048)
    from pki.keys import public_key_to_pem
    p["public_key"] = public_key_to_pem(other_pub)
    assert pki_verify(p, data_dir=pki_env)["code"] == "KEY_MISMATCH"


def test_untrusted_ca_detected(pki_env, document, tmp_path):
    other = tmp_path / "other"
    create_root_ca(other, key_size=2048)
    create_author_identity("AUTHOR_001", other, key_size=2048)
    p = pki_sign(str(document), "AUTHOR_001", data_dir=other)
    r = pki_verify(p, file_path=str(document), data_dir=pki_env)
    assert not r["valid"] and r["code"] == "UNTRUSTED_CERT"


def test_expired_certificate_rejected(tmp_path, document):
    data = tmp_path / "d"
    create_root_ca(data, key_size=2048)
    create_author_identity("OLD_AUTHOR", data, key_size=2048, valid_days=10,
                           not_before=datetime.now(timezone.utc) - timedelta(days=30))
    p = pki_sign(str(document), "OLD_AUTHOR", data_dir=data)
    assert pki_verify(p, data_dir=data)["code"] == "CERT_EXPIRED"


def test_revoked_certificate_rejected(tmp_path, document):
    data = tmp_path / "d"
    create_root_ca(data, key_size=2048)
    info = create_author_identity("BOB", data, key_size=2048)
    p = pki_sign(str(document), "BOB", data_dir=data)
    assert pki_verify(p, data_dir=data)["valid"]
    ca_key, ca_cert = load_ca(data)
    revoke_certificate(info["certificate"].serial_number, ca_key, ca_cert, data)
    r = pki_verify(p, data_dir=data)
    assert not r["valid"] and r["code"] == "CERT_REVOKED"


def test_forged_crl_rejected(tmp_path, document):
    """Une CRL signée par une autre clé que celle de la CA est refusée."""
    data = tmp_path / "d"
    create_root_ca(data, key_size=2048)
    info = create_author_identity("BOB", data, key_size=2048)
    p = pki_sign(str(document), "BOB", data_dir=data)
    evil = tmp_path / "evil"
    create_root_ca(evil, key_size=2048)
    ek, ec = load_ca(evil)
    revoke_certificate(info["certificate"].serial_number, ek, ec, evil)
    (data / "ca" / "crl.pem").write_bytes((evil / "ca" / "crl.pem").read_bytes())
    assert pki_verify(p, data_dir=data)["code"] == "CRL_INVALID"


def test_placeholder_payload_does_not_crash(pki_env):
    """Le demo/payload.json du Membre A contient des valeurs factices."""
    sample = json.loads(open("../demo/payload.json", encoding="utf-8").read())
    r = pki_verify(sample, data_dir=pki_env)
    assert not r["valid"] and r["code"] == "MALFORMED"


@pytest.mark.parametrize("payload", [None, [], "x", {}, {"document_hash": "abc"}])
def test_malformed_payloads(pki_env, payload):
    assert pki_verify(payload, data_dir=pki_env)["code"] == "MALFORMED"


def test_missing_ca_reported(tmp_path, document, pki_env):
    p = signed(pki_env, document)
    assert pki_verify(p, data_dir=tmp_path / "vide")["code"] == "NO_TRUST_ANCHOR"


def test_missing_file_reported(pki_env, document, tmp_path):
    p = signed(pki_env, document)
    r = pki_verify(p, file_path=str(tmp_path / "absent.txt"), data_dir=pki_env)
    assert r["code"] == "FILE_ERROR"


def test_sign_unknown_author_and_missing_file(pki_env, document):
    with pytest.raises(FileNotFoundError):
        pki_sign(str(document), "PERSONNE", data_dir=pki_env)
    with pytest.raises(FileNotFoundError):
        pki_sign("n_existe_pas.txt", "AUTHOR_001", data_dir=pki_env)


def test_payload_persistence(pki_env, document):
    p = signed(pki_env, document)
    path = save_payload(document, p)
    assert path == payload_path_for(document) and path.name == "oeuvre.txt.pki.json"
    assert load_payload(path) == p


def test_payload_has_common_format_fields(pki_env, document):
    p = signed(pki_env, document)
    for k in ("document_hash", "author_id", "public_key", "digital_signature", "certificate"):
        assert k in p
    assert p["document_hash"] == sha256_file_hex(document)
