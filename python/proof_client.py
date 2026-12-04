#!/usr/bin/env python3
"""Client Web3.py pour le contrat ProofOfExistence.

Commandes :
  hash <fichier>                      calcule le SHA-256
  register <fichier> <author_id>      enregistre la preuve
  verify <fichier>                    vérifie la preuve
  history                             liste les preuves (événements)
  register-json <payload.json>        enregistre depuis le JSON commun (PKI)
"""
import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from web3 import Web3

RPC_URL = "http://127.0.0.1:8545"
INFO_FILE = Path(__file__).parent / "contract_info.json"


# ───────────── OFF-CHAIN : calcul du hash ─────────────
def sha256_file(path: str) -> bytes:
    """SHA-256 d'un fichier (lecture par blocs). Retourne 32 octets."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.digest()


def hex0x(b) -> str:
    return "0x" + bytes(b).hex()


def fmt_date(ts: int) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


# ───────────── Connexion ─────────────
def connect():
    w3 = Web3(Web3.HTTPProvider(RPC_URL))
    if not w3.is_connected():
        sys.exit(f"[ERREUR] Impossible de joindre {RPC_URL}. Lancez : npx hardhat node")
    if not INFO_FILE.exists():
        sys.exit("[ERREUR] contract_info.json introuvable. Lancez le déploiement (deploy.js).")
    info = json.loads(INFO_FILE.read_text())
    contract = w3.eth.contract(address=Web3.to_checksum_address(info["address"]), abi=info["abi"])
    return w3, contract, info["abi"]


def explain_error(exc: Exception, abi: list, w3: Web3) -> str:
    """Traduit une erreur personnalisée du contrat en message lisible."""
    messages = {
        "EmptyHash": "Hash vide ou nul.",
        "EmptyAuthorId": "Identifiant d'auteur vide.",
        "AuthorIdTooLong": "Identifiant d'auteur trop long (max 64).",
        "AlreadyRegistered": "Document déjà enregistré.",
        "ProofNotFound": "Aucune preuve pour ce hash.",
    }
    text = str(exc)
    for item in abi:
        if item.get("type") == "error":
            sig = f'{item["name"]}({",".join(i["type"] for i in item["inputs"])})'
            selector = "0x" + bytes(w3.keccak(text=sig)[:4]).hex()
            if selector in text.lower():
                return messages.get(item["name"], item["name"])
    return text


# ───────────── ON-CHAIN : opérations ─────────────
def register_proof(w3, contract, abi, doc_hash: bytes, author_id: str, account_index=0):
    if not author_id:
        print("[ERREUR] author_id manquant.")
        return False
    if contract.functions.proofExists(doc_hash).call():
        author, owner, ts = contract.functions.verifyProof(doc_hash).call()
        print("[REFUSÉ] Document déjà enregistré.")
        print(f"  Premier enregistrement : {fmt_date(ts)} par {owner} (auteur {author})")
        return False

    sender = w3.eth.accounts[account_index]
    try:
        tx_hash = contract.functions.registerProof(doc_hash, author_id).transact({"from": sender})
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    except Exception as e:  # revert, nœud indisponible, etc.
        print("[ÉCHEC] Transaction refusée :", explain_error(e, abi, w3))
        return False

    if receipt["status"] != 1:
        print("[ÉCHEC] Transaction annulée par le réseau (status = 0).")
        return False

    block = w3.eth.get_block(receipt["blockNumber"])
    print("[OK] Preuve enregistrée")
    print(f"  Hash        : {hex0x(doc_hash)}")
    print(f"  Auteur      : {author_id}")
    print(f"  Transaction : {hex0x(tx_hash)}")
    print(f"  Bloc        : {receipt['blockNumber']}")
    print(f"  Horodatage  : {block['timestamp']} ({fmt_date(block['timestamp'])})")
    print(f"  Gas utilisé : {receipt['gasUsed']}")
    return True


def verify_proof(w3, contract, doc_hash: bytes) -> bool:
    print(f"Hash vérifié : {hex0x(doc_hash)}")
    if not contract.functions.proofExists(doc_hash).call():
        print("[AUCUNE PREUVE] Ce hash n'est pas enregistré sur la blockchain.")
        return False
    author, owner, ts = contract.functions.verifyProof(doc_hash).call()
    print("[PREUVE TROUVÉE]")
    print(f"  Auteur déclaré       : {author}")
    print(f"  Adresse Ethereum     : {owner}")
    print(f"  Enregistré au plus tard le : {ts} ({fmt_date(ts)})")
    return True


def show_history(contract):
    logs = contract.events.ProofRegistered.get_logs(from_block=0)
    print(f"{len(logs)} preuve(s) enregistrée(s) (total contrat : "
          f"{contract.functions.totalProofs().call()})")
    for log in logs:
        a = log["args"]
        print(f"- bloc {log['blockNumber']} | {fmt_date(a['timestamp'])} | "
              f"{hex0x(a['documentHash'])} | {a['authorId']} | {a['owner']}")


# ───────────── Intégration PKI (découplée) ─────────────
def register_from_payload(w3, contract, abi, payload: dict):
    """Accepte le JSON commun. Seuls document_hash et author_id sont utilisés.
    public_key / digital_signature / certificate sont ignorés : ils relèvent
    du module PKI et ne sont jamais envoyés sur la blockchain."""
    raw = payload.get("document_hash", "")
    raw = raw[2:] if raw.startswith("0x") else raw
    if not re.fullmatch(r"[0-9a-fA-F]{64}", raw):
        print("[ERREUR] document_hash invalide (64 caractères hexadécimaux attendus).")
        return False
    return register_proof(w3, contract, abi, bytes.fromhex(raw), payload.get("author_id", ""))


# ───────────── CLI ─────────────
def main():
    p = argparse.ArgumentParser(description="Client ProofOfExistence")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("hash").add_argument("file")
    r = sub.add_parser("register"); r.add_argument("file"); r.add_argument("author_id")
    sub.add_parser("verify").add_argument("file")
    sub.add_parser("history")
    sub.add_parser("register-json").add_argument("payload")
    args = p.parse_args()

    if args.cmd == "hash":
        print(sha256_file(args.file).hex())
        return

    w3, contract, abi = connect()
    if args.cmd == "register":
        register_proof(w3, contract, abi, sha256_file(args.file), args.author_id)
    elif args.cmd == "verify":
        verify_proof(w3, contract, sha256_file(args.file))
    elif args.cmd == "history":
        show_history(contract)
    elif args.cmd == "register-json":
        register_from_payload(w3, contract, abi, json.loads(Path(args.payload).read_text()))


if __name__ == "__main__":
    main()
