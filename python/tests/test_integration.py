"""Tests du tableau de décision (guide §7.3) et de la couche d'intégration (blockchain simulée)."""
import pytest

import integration as ig
from pki import pki_sign

OK = {"valid": True, "author_id": "AUTHOR_001", "code": "OK", "reason": "OK", "checks": {}}
KO = {"valid": False, "author_id": None, "code": "BAD_SIGNATURE", "reason": "x", "checks": {}}
CHAIN = {"author_id": "AUTHOR_001", "address": "0xabc", "timestamp": 1_700_000_000}


@pytest.mark.parametrize("chain,pki,code", [
    (CHAIN, OK, ig.FULL_PROOF),
    (CHAIN, KO, ig.PRIOR_ART_UNAUTHENTICATED),
    (None, OK, ig.SIGNED_NOT_TIMESTAMPED),
    (None, KO, ig.NO_PROOF),
    (dict(CHAIN, author_id="AUTHOR_777"), OK, ig.AUTHOR_MISMATCH_ALERT),
])
def test_decision_table(chain, pki, code):
    res = ig.merge_results(chain, pki)
    assert res["code"] == code
    assert res["alert"] == (code == ig.AUTHOR_MISMATCH_ALERT)


class FakeContract:
    """Simule proofExists / verifyProof du contrat (le hash est un bytes de 32 octets)."""
    def __init__(self, store):
        self.store = store
        self.functions = self

    def proofExists(self, h):
        return _Call(h in self.store)

    def verifyProof(self, h):
        return _Call(self.store[h])


class _Call:
    def __init__(self, v): self.v = v
    def call(self): return self.v


def test_check_document_full_and_modified(pki_env, document, monkeypatch):
    monkeypatch.setenv("PKI_DATA_DIR", str(pki_env))
    payload = pki_sign(str(document), "AUTHOR_001")
    h = bytes.fromhex(payload["document_hash"])
    contract = FakeContract({h: ("AUTHOR_001", "0xabc", 1_700_000_000)})

    assert ig.check_document(str(document), payload, contract)["code"] == ig.FULL_PROOF

    document.write_bytes(b"modifie\n")  # hash change : plus de preuve on-chain, signature invalide
    assert ig.check_document(str(document), payload, contract)["code"] == ig.NO_PROOF


def test_check_document_without_payload(pki_env, document, monkeypatch):
    monkeypatch.setenv("PKI_DATA_DIR", str(pki_env))
    h = ig.sha256_file(str(document))
    contract = FakeContract({h: ("ANON", "0xdef", 1)})
    assert ig.check_document(str(document), None, contract)["code"] == ig.PRIOR_ART_UNAUTHENTICATED
