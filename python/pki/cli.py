"""Ligne de commande du module PKI :  python -m pki <commande>

  init-ca                     crée la CA racine locale
  create-author <author_id>   génère clés RSA + certificat X.509 de l'auteur
  show-cert <author_id>       affiche le certificat de l'auteur
  sign <fichier> <author_id>  hache, signe et écrit <fichier>.pki.json
  verify <fichier>            vérifie signature, certificat et intégrité du fichier
  verify-json <payload.json>  vérifie un JSON sans le fichier (signature + certificat)
  revoke <author_id>          révoque le certificat de l'auteur (CRL)
  demo                        scénario complet (données temporaires)
"""
import argparse
import getpass
import json
import sys
from pathlib import Path

from .api import load_payload, payload_path_for, pki_sign, pki_verify, save_payload
from .ca import create_root_ca, load_ca, revoke_certificate
from .config import AUTHOR_CERT_VALID_DAYS, DEFAULT_ORGANIZATION, RSA_KEY_SIZE
from .identity import author_paths, create_author_identity, describe_certificate
from .keys import KeyPasswordError


def _utf8():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def _new_password(protect: bool, label: str):
    if not protect:
        return None
    pwd = getpass.getpass(f"Mot de passe pour protéger {label} : ")
    if pwd != getpass.getpass("Confirmez : "):
        sys.exit("[ERREUR] Les mots de passe ne correspondent pas.")
    return pwd or None


def print_result(result: dict) -> None:
    for name, ok in result["checks"].items():
        mark = "OK    " if ok else "ECHEC "
        print(f"  [{mark}] {name}")
    tag = "[VALIDE]" if result["valid"] else "[INVALIDE]"
    print(f"{tag} {result['reason']}")
    if result.get("author_id"):
        print(f"  Auteur (CN du certificat) : {result['author_id']}")


def cmd_init_ca(a):
    create_root_ca(a.data_dir, password=_new_password(a.protect_key, "la clé de la CA"),
                   key_size=a.key_size, overwrite=a.overwrite)
    print("[OK] CA racine créée.")


def cmd_create_author(a):
    info = create_author_identity(
        a.author_id, a.data_dir, key_password=_new_password(a.protect_key, "la clé privée de l'auteur"),
        organization=a.organization, email=a.email, valid_days=a.days,
        key_size=a.key_size, overwrite=a.overwrite,
    )
    print(f"[OK] Identité « {a.author_id} » créée dans {info['paths']['dir']}")
    for k, v in describe_certificate(info["certificate"]).items():
        print(f"  {k:<19}: {v}")
    print("  ATTENTION : private_key.pem ne doit jamais être partagée ni versionnée.")


def cmd_show_cert(a):
    from cryptography import x509
    cert = x509.load_pem_x509_certificate(author_paths(a.author_id, a.data_dir)["certificate"].read_bytes())
    for k, v in describe_certificate(cert).items():
        print(f"{k:<19}: {v}")


def cmd_sign(a):
    payload = pki_sign(a.file, a.author_id, data_dir=a.data_dir)
    out = save_payload(a.file, payload)
    print(f"[OK] Document signé : {a.file}")
    print(f"  document_hash : {payload['document_hash']}")
    print(f"  JSON commun   : {out}")


def cmd_verify(a):
    path = Path(a.payload) if a.payload else payload_path_for(a.file)
    if not path.exists():
        sys.exit(f"[ERREUR] JSON PKI introuvable : {path} (lancez « sign » d'abord)")
    result = pki_verify(load_payload(path), file_path=a.file, data_dir=a.data_dir)
    print_result(result)
    sys.exit(0 if result["valid"] else 1)


def cmd_verify_json(a):
    result = pki_verify(load_payload(a.payload), data_dir=a.data_dir)
    print_result(result)
    sys.exit(0 if result["valid"] else 1)


def cmd_revoke(a):
    from cryptography import x509
    ca_key, ca_cert = load_ca(a.data_dir)
    cert = x509.load_pem_x509_certificate(author_paths(a.author_id, a.data_dir)["certificate"].read_bytes())
    revoke_certificate(cert.serial_number, ca_key, ca_cert, a.data_dir)
    print(f"[OK] Certificat de « {a.author_id} » révoqué (serial {cert.serial_number:x}).")


def cmd_demo(a):
    from .demo import run_demo
    run_demo()


def build_parser():
    p = argparse.ArgumentParser(prog="python -m pki", description="Module PKI (Membre B)")
    p.add_argument("--data-dir", default=None, help="dossier des données PKI (défaut : python/pki_data)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init-ca"); s.set_defaults(fn=cmd_init_ca)
    s.add_argument("--protect-key", action="store_true", help="chiffre la clé de la CA avec un mot de passe")
    s.add_argument("--key-size", type=int, default=RSA_KEY_SIZE)
    s.add_argument("--overwrite", action="store_true")

    s = sub.add_parser("create-author"); s.set_defaults(fn=cmd_create_author)
    s.add_argument("author_id")
    s.add_argument("--organization", default=DEFAULT_ORGANIZATION)
    s.add_argument("--email")
    s.add_argument("--days", type=int, default=AUTHOR_CERT_VALID_DAYS, help="durée de validité du certificat")
    s.add_argument("--protect-key", action="store_true", help="chiffre la clé privée avec un mot de passe")
    s.add_argument("--key-size", type=int, default=RSA_KEY_SIZE)
    s.add_argument("--overwrite", action="store_true")

    s = sub.add_parser("show-cert"); s.set_defaults(fn=cmd_show_cert); s.add_argument("author_id")

    s = sub.add_parser("sign"); s.set_defaults(fn=cmd_sign)
    s.add_argument("file"); s.add_argument("author_id")

    s = sub.add_parser("verify"); s.set_defaults(fn=cmd_verify)
    s.add_argument("file"); s.add_argument("--payload", help="JSON PKI (défaut : <fichier>.pki.json)")

    s = sub.add_parser("verify-json"); s.set_defaults(fn=cmd_verify_json); s.add_argument("payload")

    s = sub.add_parser("revoke"); s.set_defaults(fn=cmd_revoke); s.add_argument("author_id")

    s = sub.add_parser("demo"); s.set_defaults(fn=cmd_demo)
    return p


def main(argv=None):
    _utf8()
    args = build_parser().parse_args(argv)
    try:
        args.fn(args)
    except (FileNotFoundError, FileExistsError, ValueError, KeyPasswordError) as exc:
        sys.exit(f"[ERREUR] {exc}")


if __name__ == "__main__":
    main()
