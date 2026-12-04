#!/usr/bin/env python3
"""Couche d'intégration Blockchain (Membre A) <-> PKI (Membre B).

  python integration.py protect <fichier> <author_id>   signe (PKI) puis enregistre (blockchain)
  python integration.py check <fichier> [--payload p]   vérifie (blockchain + PKI) et conclut

Règles (guide d'intégration) :
  * seuls document_hash et author_id partent sur la blockchain ;
  * public_key, digital_signature et certificate restent côté PKI ;
  * on n'enregistre que des documents déjà validés par la PKI ;
  * author_id = Common Name (CN) du certificat X.509.
"""
import argparse
import sys
from pathlib import Path

from pki import load_payload, payload_path_for, pki_sign, pki_verify, save_payload
from pki.cli import print_result
from pki.keys import KeyPasswordError
from proof_client import connect, fmt_date, register_from_payload, sha256_file

# ───────────── Tableau de décision (guide §7.3) ─────────────
FULL_PROOF = "FULL_PROOF"
PRIOR_ART_UNAUTHENTICATED = "PRIOR_ART_UNAUTHENTICATED"
SIGNED_NOT_TIMESTAMPED = "SIGNED_NOT_TIMESTAMPED"
NO_PROOF = "NO_PROOF"
AUTHOR_MISMATCH_ALERT = "AUTHOR_MISMATCH_ALERT"

_MESSAGES = {
    FULL_PROOF: "PREUVE COMPLETE : antériorité (date) + identité et intégrité de l'auteur.",
    PRIOR_ART_UNAUTHENTICATED: "Antériorité prouvée mais auteur NON authentifié "
                               "(signature absente ou invalide, ou certificat refusé).",
    SIGNED_NOT_TIMESTAMPED: "Document signé mais NON horodaté : aucune preuve d'antériorité sur la blockchain.",
    NO_PROOF: "AUCUNE PREUVE.",
    AUTHOR_MISMATCH_ALERT: "ALERTE : l'author_id enregistré sur la blockchain ne correspond pas au certificat "
                           "(usurpation possible ou erreur).",
}


def merge_results(chain_info: dict | None, pki_result: dict) -> dict:
    """Fusionne la réponse blockchain et la réponse PKI (fonction pure, testable).

    chain_info : None si le hash n'est pas on-chain, sinon
                 {"author_id", "address", "timestamp"}.
    pki_result : résultat de pki_verify (clés « valid » et « author_id »).
    """
    on_chain, pki_ok = chain_info is not None, bool(pki_result.get("valid"))
    if on_chain and pki_ok and chain_info["author_id"] != pki_result.get("author_id"):
        code = AUTHOR_MISMATCH_ALERT
    elif on_chain and pki_ok:
        code = FULL_PROOF
    elif on_chain:
        code = PRIOR_ART_UNAUTHENTICATED
    elif pki_ok:
        code = SIGNED_NOT_TIMESTAMPED
    else:
        code = NO_PROOF
    return {"code": code, "message": _MESSAGES[code], "alert": code == AUTHOR_MISMATCH_ALERT,
            "blockchain": chain_info, "pki": pki_result}


# ───────────── Scénario 7.1 : protéger une œuvre ─────────────
def protect_document(file_path: str, author_id: str, password: str | None = None):
    """Signe (PKI), contrôle (PKI), puis enregistre sur la blockchain. Retourne (payload, ok)."""
    payload = pki_sign(file_path, author_id, password=password)
    check = pki_verify(payload, file_path=file_path)
    if not check["valid"]:
        raise RuntimeError("Refusé par la PKI : " + check["reason"])  # rien n'est envoyé on-chain
    save_payload(file_path, payload)  # JSON commun conservé à côté du document
    w3, contract, abi = connect()
    ok = register_from_payload(w3, contract, abi, payload)  # lit uniquement hash + author_id
    return payload, ok


# ───────────── Scénario 7.2 : vérifier une œuvre ─────────────
def check_document(file_path: str, payload: dict | None = None, contract=None) -> dict:
    """Recalcule le hash, interroge la blockchain, vérifie la PKI et fusionne."""
    if contract is None:
        _, contract, _ = connect()
    doc_hash = sha256_file(file_path)

    chain_info = None
    if contract.functions.proofExists(doc_hash).call():
        author, owner, ts = contract.functions.verifyProof(doc_hash).call()
        chain_info = {"author_id": author, "address": owner, "timestamp": ts}

    if payload is None:
        path = payload_path_for(file_path)
        payload = load_payload(path) if path.exists() else None
    pki_result = (pki_verify(payload, file_path=file_path) if payload
                  else {"valid": False, "code": "NO_PAYLOAD", "reason": "Pas de JSON PKI.",
                        "author_id": None, "checks": {}})
    return merge_results(chain_info, pki_result)


def print_report(res: dict) -> None:
    print("--- Blockchain ---")
    if res["blockchain"]:
        c = res["blockchain"]
        print(f"[PREUVE TROUVEE] auteur déclaré : {c['author_id']} | adresse : {c['address']}")
        print(f"  Enregistré au plus tard le : {c['timestamp']} ({fmt_date(c['timestamp'])})")
    else:
        print("[AUCUNE PREUVE] Ce hash n'est pas enregistré sur la blockchain.")
    print("--- PKI ---")
    print_result(res["pki"])
    print("--- Conclusion ---")
    print(("/!\\ " if res["alert"] else "") + res["message"])


def main():
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    p = argparse.ArgumentParser(description="Intégration Blockchain + PKI")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("protect"); a.add_argument("file"); a.add_argument("author_id")
    b = sub.add_parser("check"); b.add_argument("file"); b.add_argument("--payload")
    args = p.parse_args()
    try:
        if args.cmd == "protect":
            payload, ok = protect_document(args.file, args.author_id)
            print(f"JSON commun : {payload_path_for(args.file)}")
            sys.exit(0 if ok else 1)
        res = check_document(args.file, load_payload(args.payload) if args.payload else None)
        print_report(res)
        sys.exit(0 if res["code"] == FULL_PROOF else 1)
    except (FileNotFoundError, ValueError, RuntimeError, KeyPasswordError) as exc:
        sys.exit(f"[ERREUR] {exc}")


if __name__ == "__main__":
    main()
