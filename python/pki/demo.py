"""Scénario de démonstration PKI (hors blockchain), dans un dossier temporaire."""
import base64
import json
import tempfile
from pathlib import Path

from .api import pki_sign, pki_verify, save_payload
from .ca import create_root_ca, load_ca, revoke_certificate
from .cli import print_result
from .identity import create_author_identity, describe_certificate


def _step(n, title):
    print(f"\n=== Etape {n} : {title} ===")


def run_demo():
    with tempfile.TemporaryDirectory() as tmp:
        data = Path(tmp) / "pki_data"
        doc = Path(tmp) / "rapport.txt"
        doc.write_text("Rapport de projet - version 1\n", encoding="utf-8")

        _step(1, "CA racine + identité numérique de l'auteur (RSA 3072, X.509)")
        create_root_ca(data)
        info = create_author_identity("AUTHOR_001", data, email="auteur@example.org")
        for k, v in describe_certificate(info["certificate"]).items():
            print(f"  {k:<19}: {v}")

        _step(2, "Signature du document (SHA-256 puis RSA-PSS)")
        payload = pki_sign(str(doc), "AUTHOR_001", data_dir=data)
        save_payload(doc, payload)
        print(f"  document_hash : {payload['document_hash']}")
        print(f"  signature     : {payload['digital_signature'][:48]}...")

        _step(3, "Vérification du document intact")
        print_result(pki_verify(payload, file_path=doc, data_dir=data))

        _step(4, "Modification du document d'un seul caractère")
        doc.write_text("Rapport de projet - version 2\n", encoding="utf-8")
        print_result(pki_verify(payload, file_path=doc, data_dir=data))
        doc.write_text("Rapport de projet - version 1\n", encoding="utf-8")

        _step(5, "Falsification du hash dans le JSON (la signature ne correspond plus)")
        forged = dict(payload, document_hash="0" * 63 + "1")
        print_result(pki_verify(forged, data_dir=data))

        _step(6, "Falsification de la signature (1 bit inversé)")
        sig = bytearray(base64.b64decode(payload["digital_signature"]))
        sig[0] ^= 0x01
        forged = dict(payload, digital_signature=base64.b64encode(bytes(sig)).decode())
        print_result(pki_verify(forged, data_dir=data))

        _step(7, "Usurpation : author_id changé, certificat et signature inchangés")
        print_result(pki_verify(dict(payload, author_id="AUTHOR_999"), data_dir=data))

        _step(8, "Certificat d'une autre CA (non reconnue)")
        other = Path(tmp) / "autre_pki"
        create_root_ca(other, key_size=2048)
        create_author_identity("AUTHOR_001", other, key_size=2048)
        evil = pki_sign(str(doc), "AUTHOR_001", data_dir=other)
        print_result(pki_verify(evil, file_path=doc, data_dir=data))

        _step(9, "Révocation du certificat par la CA (CRL signée)")
        ca_key, ca_cert = load_ca(data)
        revoke_certificate(info["certificate"].serial_number, ca_key, ca_cert, data)
        print_result(pki_verify(payload, file_path=doc, data_dir=data))
        print("\nDémo terminée (données temporaires supprimées).")
