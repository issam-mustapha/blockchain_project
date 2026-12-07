<div align="center">

# 🔐 Decentralized Copyright Management & Proof of Prior Existence

**A blockchain timestamping system with PKI-based author authentication and document integrity verification.**

![Solidity](https://img.shields.io/badge/Solidity-0.8.24-363636?logo=solidity&logoColor=white)
![Hardhat](https://img.shields.io/badge/Hardhat-2-FFF100?logo=ethereum&logoColor=black)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Web3.py](https://img.shields.io/badge/Web3.py-7%2B-F16822)
![RSA](https://img.shields.io/badge/RSA--PSS-3072%20bits-1F4E79)
![X.509](https://img.shields.io/badge/X.509-v3-1F4E79)
![Contract tests](https://img.shields.io/badge/contract%20tests-13%20passing-2EA44F)
![PKI tests](https://img.shields.io/badge/PKI%20%26%20integration%20tests-45%20passing-2EA44F)

*Mini-project · Module Blockchain · Master in Artificial Intelligence and Cybersecurity (IAC)*
*Université Sultan Moulay Slimane — Faculté des Sciences Appliquées, Béni Mellal · 2026 – 2027*

</div>

---

## 📖 Table of Contents

- [Overview](#-overview)
- [Key Features](#-key-features)
- [Architecture](#-architecture)
- [How It Works](#-how-it-works)
- [Quick Start](#-quick-start)
- [Command Reference](#-command-reference)
- [Verification Checks and Reason Codes](#-verification-checks-and-reason-codes)
- [Decision Table](#-decision-table)
- [Testing](#-testing)
- [Project Structure](#-project-structure)
- [Security Analysis and Limits](#-security-analysis-and-limits)
- [Future Work](#-future-work)
- [Team](#-team)
- [References](#-references)

---

## 🎯 Overview

Proving that a digital work existed at a given date, and that it was created by a given person, is difficult: file metadata can be edited in seconds, e-mails can be forged, and a classical timestamping service relies on a single trusted third party.

This project combines two complementary technologies to build a **decentralized proof of prior existence**:

| Technology | Question answered | Proof provided |
|---|---|---|
| ⛓️ **Blockchain** (Solidity smart contract) | *Was this hash registered, when, and by which address?* | Prior existence (date) |
| 🛡️ **PKI** (RSA, X.509, RSA-PSS) | *Who is the author, and is the document intact and signed?* | Identity and integrity |

> The document itself is **never published**. Only its 32-byte SHA-256 fingerprint and an author identifier go on-chain.

---

## ✨ Key Features

- **Immutable timestamping** — a registered proof can never be modified or deleted; the first registration of a hash always wins.
- **Trustworthy metadata** — the owner address (`msg.sender`) and date (`block.timestamp`) come from the blockchain, never from user input.
- **PKI-based authentication** — RSA-3072 key pair, X.509 v3 certificate issued by a project CA, RSA-PSS signature.
- **Revocation support** — CRL signed by the CA; expired or revoked certificates are refused.
- **9 independent verification checks** with **12 precise reason codes** for rejected documents.
- **Validate before registering** — only documents validated by the PKI are sent to the blockchain.
- **Loose coupling** — the contract works without the PKI, and the PKI works without the blockchain (`python -m pki demo` runs fully offline).
- **Privacy by design** — only the hash and the identifier are public.

---

## 🏗️ Architecture

The system is split into three loosely coupled components. Only the Python integration layer knows both the PKI and the blockchain.

```mermaid
flowchart LR
    A["👤 AUTHOR<br/>Document (file)<br/>stays on the author's computer"]
    B["🛡️ PKI MODULE<br/>RSA-3072 + CA<br/>X.509 certificate<br/>SHA-256 + RSA-PSS<br/>9-step verification"]
    C["🔗 INTEGRATION LAYER<br/>integration.py<br/>protect / check<br/>decision table"]
    D["⛓️ SMART CONTRACT<br/>ProofOfExistence.sol<br/>hash + author ID<br/>owner + block timestamp"]
    E["📄 OFF-CHAIN PKI DATA<br/>public key · signature · certificate<br/>stored in &lt;file&gt;.pki.json"]

    A -- "document file" --> B
    B -- "signed verification data (JSON)" --> C
    B -. "signature + certificate" .-> E
    C -- "document hash + author ID" --> D
    D -- "owner + timestamp" --> C
```

### Data ownership: what goes where

| Data | Provided by | On-chain? | Comment |
|---|---|:---:|---|
| `document_hash` | User / PKI module | ✅ | SHA-256 of the raw file bytes (32 bytes) |
| `author_id` | User / PKI module | ✅ | 1–64 characters; equals the CN of the author's certificate |
| `blockchain_address` | Blockchain (`msg.sender`) | ✅ | Account that sent the transaction |
| `timestamp` | Blockchain (`block.timestamp`) | ✅ | Unix seconds (UTC); cannot be forged by the user |
| `public_key` | PKI module | ❌ | Stays on the PKI side |
| `digital_signature` | PKI module | ❌ | Stays on the PKI side |
| `certificate` | PKI module | ❌ | Stays on the PKI side |

---

## ⚙️ How It Works

### 🛡️ Protecting a work

1. The author chooses a document.
2. **[PKI]** The module computes the hash, signs it and builds the common JSON.
3. **[PKI]** Preliminary control: are the certificate and the signature valid? If not, the process stops and **nothing is sent to the blockchain**.
4. **[Integration]** Only `document_hash` and `author_id` are sent to the contract.
5. **[Blockchain]** The contract checks the inputs and the absence of a duplicate, stores the proof and emits the `ProofRegistered` event.
6. **[Integration]** The transaction hash, block number, timestamp and address are returned; the JSON is saved next to the document.

### 🔎 Verifying a work

1. The document (and, if available, its `.pki.json`) is provided.
2. **[Integration]** The hash is recomputed.
3. **[Blockchain]** Does this hash exist? If yes, `author_id`, address and timestamp are retrieved.
4. **[PKI]** Are the signature and certificate valid? Is the file unmodified? Does `author_id` match the certificate?
5. **[Integration]** Both results are merged according to the [decision table](#-decision-table).

### 🧾 Common data format

```json
{
  "document_hash": "SHA256_HASH",
  "author_id": "AUTHOR_001",
  "public_key": "PUBLIC_KEY",
  "digital_signature": "DIGITAL_SIGNATURE",
  "certificate": "X509_CERTIFICATE"
}
```

The blockchain client reads only `document_hash` and `author_id`. The file is stored next to the document as `<document>.pki.json`.

### 🔑 Hash rule

Both sides compute exactly the same fingerprint: **SHA-256 on the raw bytes of the file**, written as **64 lowercase hexadecimal characters** (the `0x` prefix is accepted on input).

### Cryptographic choices

| Topic | Decision |
|---|---|
| Key pair | RSA 3072 bits, exponent 65537, PKCS#8 PEM; optional password protection (`--protect-key`) |
| Signed data | The 32-byte SHA-256 digest, identical to the fingerprint on-chain |
| Signature scheme | RSA-PSS with MGF1(SHA-256) and a 32-byte salt |
| Certificate profile | X.509 v3, `CA:FALSE`, Key Usage = `digitalSignature` + `contentCommitment`, validity 365 days (CA: 10 years) |
| `author_id` | Equal to the certificate CN; letters, digits, `_`, `-` and `.` only |
| Revocation | CRL signed by the CA |

---

## 🚀 Quick Start

### Prerequisites

- **Node.js** and **npm** (Hardhat and contract tests)
- **Python 3.11+**
- Windows PowerShell *(on Linux / macOS, use `source venv/bin/activate` and `/` in paths)*

### Installation

```powershell
# project root
npm install

cd python
python -m venv venv
venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Run the complete system

```powershell
# Terminal 1 (project root): local blockchain
npx hardhat node

# Terminal 2 (project root): deploy the contract
npx hardhat run scripts/deploy.js --network localhost

# Terminal 3 (python folder, virtual environment active)
python -m pki init-ca
python -m pki create-author AUTHOR_001
python integration.py protect ..\demo\document_test.txt AUTHOR_001
python integration.py check ..\demo\document_test.txt
```

> [!NOTE]
> Restarting `hardhat node` resets the local chain: **redeploy the contract** before registering documents. A document hash can be registered only once per blockchain.

> [!TIP]
> If PowerShell blocks `npx` because of the script execution policy, use `npx.cmd` instead.

### Try the PKI alone (offline)

```powershell
cd python
python -m pki demo      # replays 9 steps, including every tampering scenario
```

### Expected result

```text
[OK] Preuve enregistrée
 Hash        : 0x66a4dd12...95ce05b36
 Auteur      : AUTHOR_001
 Bloc        : 2
 Gas utilisé : 114754
--- Blockchain ---
[PREUVE TROUVEE] auteur déclaré : AUTHOR_001
--- PKI ---
[VALIDE] OK : signature, certificat et intégrité valides.
--- Conclusion ---
PREUVE COMPLETE : antériorité (date) + identité et intégrité de l'auteur.
```

> The command-line tools print their messages in **French**, the working language of the team.

---

## 🧰 Command Reference

### Blockchain

| Command | Purpose |
|---|---|
| `npx hardhat node` | Start the local blockchain |
| `npx hardhat run scripts/deploy.js --network localhost` | Deploy the contract and export its address and ABI to `python/contract_info.json` |
| `npx hardhat test` | Run the 13 contract tests |
| `python proof_client.py hash <file>` | Compute the SHA-256 of a file |
| `python proof_client.py register <file> <author_id>` | Register a proof on the blockchain |
| `python proof_client.py verify <file>` | Look up the proof: author, address, date |
| `python proof_client.py history` | List registrations from the event log |
| `python proof_client.py register-json <payload.json>` | Register from the common JSON format |

### PKI

| Command | Purpose |
|---|---|
| `python -m pki init-ca` | Create the root CA |
| `python -m pki create-author <author_id>` | Create an author identity (key pair + certificate) |
| `python -m pki show-cert <author_id>` | Display an author's certificate |
| `python -m pki sign <file> <author_id>` | Sign a document and write `<file>.pki.json` |
| `python -m pki verify <file>` | Verify signature, certificate and integrity |
| `python -m pki verify-json <payload.json>` | Verify a JSON without the document |
| `python -m pki revoke <author_id>` | Revoke an author's certificate |
| `python -m pki demo` | Run the offline PKI scenario (9 steps) |

### Integration

| Command | Purpose |
|---|---|
| `python integration.py protect <file> <author_id>` | Validate with the PKI, then register on the blockchain |
| `python integration.py check <file>` | Verify with the blockchain **and** the PKI, then conclude |
| `python -m pytest` | Run the PKI and integration tests |

---

## ✅ Verification Checks and Reason Codes

`pki_verify` never raises an exception on invalid input. It runs nine independent checks, reports every one of them, and returns the first failure as the reason.

| # | Check | Failure code |
|:-:|---|---|
| 1 | JSON well formed (fields, hash format, Base64, PEM) | `MALFORMED` |
| 2 | Certificate issued by the trusted CA | `UNTRUSTED_CERT` / `NO_TRUST_ANCHOR` |
| 3 | Certificate within its validity period | `CERT_EXPIRED` |
| 4 | Certificate not revoked (signed CRL) | `CERT_REVOKED` / `CRL_INVALID` |
| 5 | End-entity certificate allowed to sign | `BAD_CERT_USAGE` |
| 6 | Supplied public key equals the certificate's key | `KEY_MISMATCH` |
| 7 | `author_id` equals the certificate CN | `AUTHOR_MISMATCH` |
| 8 | Signature valid for the hash (certificate's key) | `BAD_SIGNATURE` |
| 9 | File unmodified (recomputed hash = signed hash) | `DOCUMENT_MODIFIED` / `FILE_ERROR` |

### Attacks detected

| Attack or situation | Detected as |
|---|---|
| Document modified (even a single bit) | `DOCUMENT_MODIFIED` |
| Hash forged in the JSON | `BAD_SIGNATURE` |
| Signature altered (one bit flipped) | `BAD_SIGNATURE` |
| `author_id` changed (impersonation) | `AUTHOR_MISMATCH` |
| Public key substituted | `KEY_MISMATCH` |
| Certificate issued by an unknown CA | `UNTRUSTED_CERT` |
| Expired certificate | `CERT_EXPIRED` |
| Revoked certificate | `CERT_REVOKED` |
| CRL forged by another key | `CRL_INVALID` |
| Placeholder or malformed JSON | `MALFORMED` (no crash) |
| Malicious identifier such as `../x` | Rejected at validation |

---

## 🧮 Decision Table

| Blockchain: hash found? | PKI: signature & certificate valid? | Conclusion |
|:-:|:-:|---|
| ✅ Yes | ✅ Yes | **Complete proof**: prior existence (date) + identity and integrity |
| ✅ Yes | ❌ No | Prior existence proven, but **author not authenticated** |
| ❌ No | ✅ Yes | Signed but **not timestamped**: no proof of prior existence |
| ❌ No | ❌ No | **No proof** |
| ✅ Yes, but on-chain `author_id` ≠ certificate CN | — | ⚠️ **Alert**: possible impersonation or error |

> If a document is modified, even by one character, its hash changes completely: the blockchain finds no proof for the new hash, **and** the PKI reports a mismatch. Two independent mechanisms detect the same alteration.

---

## 🧪 Testing

| Suite | Tool | Content | Result |
|---|---|---|:-:|
| Smart contract | Hardhat (JavaScript) | Registration, duplicate, verification, timestamp, address, input validation, history | **13 passing** |
| PKI & integration | pytest | Hashes, keys, certificates, signatures, 11 attack scenarios, decision table | **45 passed** |
| End-to-end *(optional)* | pytest + eth-tester | Real contract bytecode: protect, check, duplicate, modification, anonymous, impersonation | Skipped unless enabled |

To enable the optional end-to-end module:

```powershell
npx hardhat compile
pip install "web3[tester]"
python -m pytest
```

---

## 📁 Project Structure

```text
blockchain-proof/
├── contracts/
│   └── ProofOfExistence.sol        # Smart contract (Member A)
├── test/
│   └── ProofOfExistence.test.js    # Hardhat tests (Member A)
├── scripts/
│   └── deploy.js                   # Deployment + ABI export
├── python/
│   ├── proof_client.py             # Web3.py client (Member A)
│   ├── integration.py              # protect / check (A + B)
│   ├── pki/                        # PKI package (Member B)
│   │   ├── keys.py  ca.py  identity.py  integrity.py
│   │   └── signing.py  verification.py  api.py  cli.py  demo.py
│   ├── tests/                      # pytest suites (Member B)
│   └── requirements.txt
├── demo/                           # Sample files
├── docs/
│   ├── rapport_pki.md              # PKI report
│   └── decisions_integration.md    # Integration decisions
├── README.md
├── package.json
└── hardhat.config.js
```

---

## 🛡️ Security Analysis and Limits

### What the system proves

- **Blockchain:** this hash was registered by this Ethereum address *at the latest* at the block date.
- **PKI:** a certificate issued by the project CA signed this exact hash, and the presented file matches it.

### What it does **not** prove

- The **legal identity** of the author (the CA is the project's own).
- The **real creation date** of the document, which may predate its registration.
- **Absolute authorship**: someone holding a copy can register its hash first. The PKI mitigates this, since only the certificate holder can produce a valid signature for the identity.

### Threats and mitigations

| Threat | Mitigation or remaining limit |
|---|---|
| Modification of the document | Hash comparison on both the blockchain and PKI sides |
| Impersonation | `author_id` must equal the certificate CN; signature checked with the certificate's key |
| Fake CA / forged certificate | Only certificates issued by the trusted CA are accepted |
| Compromised private key | Optional password protection; revocation via CRL |
| Front-running (public network) | Not applicable locally; commit-reveal proposed as future work |
| Public data | Only the hash and identifier are published, never the document |
| Block timestamp | Tolerance of a few seconds, set by the validator |
| Local network | The Hardhat chain resets on restart and has no real evidentiary value; a public testnet/network is required |
| CA and CRL | Single local CA, locally checked CRL (educational scope); production needs a recognised CA and CRL/OCSP distribution |

> [!WARNING]
> - `python/pki_data/` contains **private keys**. It is listed in `.gitignore` and must **never** be shared or committed.
> - The accounts and private keys displayed by `hardhat node` are **public test keys**. Never use them on a real network.

---

## 🔭 Future Work

- 🔗 **Link proof to PKI** — contract v2 with an optional `metadataHash` (hash of the PKI JSON).
- 🏃 **Anti front-running** — commit-reveal registration scheme.
- 🌐 **Public testnet** — deployment on Sepolia.
- 🖥️ **User interface** — web app (React + ethers.js).
- 🌳 **Batch proofs** — Merkle trees to register many documents in one transaction.
- 🔒 **Stronger key protection** — hardware tokens / HSM, and OCSP for online revocation checking.

---

## 👥 Team

| | Member A | Member B |
|---|---|---|
| **Name** | **Mouad Khannafour** | **Issam Adoch** |
| **Theme** | Blockchain development | Security, PKI and document integrity |
| **Technologies** | Solidity, Hardhat, Web3.py, Ethereum | Python, `cryptography`, RSA, X.509, SHA-256 |
| **Deliverables** | `ProofOfExistence.sol`, deployment script, contract tests, Python blockchain client | Key and certificate generation, signature and verification system, CA with revocation, tests |

**Instructor:** Prof. Mouad Zouina

Both members jointly defined the common data format, the hash rule and the decision table of the integration layer.

---

## 📚 References

- NIST FIPS 180-4 — *Secure Hash Standard (SHA-256)*
- RFC 5280 — *Internet X.509 PKI Certificate and CRL Profile*
- RFC 8017 — *PKCS #1: RSA Cryptography Specifications v2.2 (RSASSA-PSS)*
- [Ethereum documentation](https://ethereum.org/developers) · [Solidity](https://docs.soliditylang.org) · [Hardhat](https://hardhat.org) · [Web3.py](https://web3py.readthedocs.io) · [cryptography](https://cryptography.io)

---

<div align="center">

*Built for the Blockchain module — Master IAC, FSA Béni Mellal, 2026 – 2027.*

</div>
