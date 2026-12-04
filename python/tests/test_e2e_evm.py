"""Intégration de bout en bout sur le VRAI bytecode du contrat, dans une EVM Python (eth-tester).

Ignoré si eth-tester ou artifacts/ (npx hardhat compile) sont absents.
Installation : pip install "web3[tester]"
"""
import json
from pathlib import Path

import pytest

pytest.importorskip("eth_tester")
from web3 import EthereumTesterProvider, Web3  # noqa: E402

import integration as ig  # noqa: E402
import proof_client as pc  # noqa: E402
from pki import pki_sign, save_payload  # noqa: E402

ARTIFACT = Path(__file__).resolve().parents[2] / "artifacts/contracts/ProofOfExistence.sol/ProofOfExistence.json"
pytestmark = pytest.mark.skipif(not ARTIFACT.exists(), reason="contrat non compilé (npx hardhat compile)")


@pytest.fixture()
def chain(monkeypatch, pki_env):
    art = json.loads(ARTIFACT.read_text(encoding="utf-8"))
    w3 = Web3(EthereumTesterProvider())
    tx = w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"]).constructor().transact({"from": w3.eth.accounts[0]})
    addr = w3.eth.wait_for_transaction_receipt(tx)["contractAddress"]
    contract = w3.eth.contract(address=addr, abi=art["abi"])
    monkeypatch.setenv("PKI_DATA_DIR", str(pki_env))
    monkeypatch.setattr(ig, "connect", lambda: (w3, contract, art["abi"]))
    return w3, contract, art["abi"]


def test_protect_check_modify_duplicate(chain, document):
    payload, ok = ig.protect_document(str(document), "AUTHOR_001")
    assert ok
    assert ig.check_document(str(document))["code"] == ig.FULL_PROOF
    _, again = ig.protect_document(str(document), "AUTHOR_001")
    assert again is False  # doublon refusé par le contrat
    document.write_bytes(b"modifie\n")
    assert ig.check_document(str(document))["code"] == ig.NO_PROOF


def test_anonymous_registration_and_usurpation(chain, tmp_path):
    w3, contract, abi = chain
    anon = tmp_path / "anon.txt"; anon.write_text("a\n")
    pc.register_proof(w3, contract, abi, pc.sha256_file(str(anon)), "ANON")
    assert ig.check_document(str(anon))["code"] == ig.PRIOR_ART_UNAUTHENTICATED

    stolen = tmp_path / "stolen.txt"; stolen.write_text("s\n")
    save_payload(stolen, pki_sign(str(stolen), "AUTHOR_001"))
    pc.register_proof(w3, contract, abi, pc.sha256_file(str(stolen)), "AUTHOR_777")
    assert ig.check_document(str(stolen))["code"] == ig.AUTHOR_MISMATCH_ALERT


def test_pki_refusal_blocks_registration(chain, document, monkeypatch):
    monkeypatch.setattr(ig, "pki_verify", lambda *a, **k: {"valid": False, "reason": "test", "code": "X"})
    with pytest.raises(RuntimeError):
        ig.protect_document(str(document), "AUTHOR_001")
    assert chain[1].functions.totalProofs().call() == 0  # rien n'est parti sur la blockchain
