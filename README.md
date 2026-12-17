# QORVA — Quantum-Resilient Vault Architecture

> **Secure Today. Ready for Q-Day.**

**QORVA** is a quantum-resilient smart account protocol built on **Stellar Protocol 30 ("Bell")**, enabling hybrid classical + post-quantum cryptographic security, progressive post-quantum migration, tiered spending policies, and atomic emergency key recovery using native **CAP-0087 (NIST FIPS 204 ML-DSA)** host verification.

Built for **Stellar Hacks: Full Orbit (2026)**.

---

## Why QORVA?

More than \$5 billion in tokenized treasuries, funds, and institutional assets now live on Stellar. Classical Ed25519 accounts face long-term cryptographic risk from quantum computing ("Harvest Now, Decrypt Later" and eventual Q-Day key compromise). However, switching straight to a single post-quantum key without a migration path or recovery guardrail is operationally risky.

QORVA solves this with a **0-to-1 post-quantum smart account architecture**:

1. **Hybrid Cryptographic Mode (`Ed25519 + ML-DSA`)** — Requires *both* a classical Ed25519 signature and a NIST FIPS 204 ML-DSA signature in `__check_auth`. An attacker must break both schemes simultaneously.
2. **Tiered Post-Quantum Security Policy** — Routine transfers at or below a configurable `fast_tier_limit` can use compact **ML-DSA-44** (NIST Category 2, 2,420B sig). High-value transfers, multi-call batches, and all vault admin operations strictly require **ML-DSA-65** (NIST Category 3, 3,309B sig) or **ML-DSA-87**.
3. **One-Way Migration to Pure Post-Quantum (`PurePq`)** — Permanently revokes classical Ed25519 keys on-chain when an organization is ready to go 100% post-quantum.
4. **Atomic Q-Day Emergency Failover (`ML-DSA-87` Cold Recovery)** — If Ed25519 or operational keys are compromised (or the vault is frozen), a pre-registered **NIST Category 5 ML-DSA-87 Cold Recovery Key** signs a domain-separated, nonce-protected digest (`QORVA:QDAY_FAILOVER:V1:`) that atomically revokes Ed25519, forces `PurePq` mode, and rotates in fresh operational ML-DSA keys in a single transaction.

---

## Live Stellar Testnet Deployments (Protocol 30 "Bell")

All contracts and transactions below are live and verifiable on **Stellar Testnet**:

| Artifact / Action | Address / Transaction Hash | Explorer |
|---|---|---|
| **WASM Upload (`qorva_vault.wasm`, 18.9 KB)** | `b43491e7065d0481784d9ae64042b72d680044b61dee9274126e1e76d71e8bcd` | [Stellar Expert](https://stellar.expert/explorer/testnet/tx/b43491e7065d0481784d9ae64042b72d680044b61dee9274126e1e76d71e8bcd) |
| **Hybrid QORVA Vault (Ed25519 + ML-DSA-44/65/87)** | `CA3NTDXEK2IEWJCYDLO32TVFONHWBWVZ54UULVNJBHMRWP3NJONVI7B5` | [Stellar Lab](https://lab.stellar.org/r/testnet/contract/CA3NTDXEK2IEWJCYDLO32TVFONHWBWVZ54UULVNJBHMRWP3NJONVI7B5) |
| **Hybrid Vault Deploy Tx** | `e19280051da855ceb27e31b15e1304c205a43dd56f6c63d28193862364e4e443` | [Stellar Expert](https://stellar.expert/explorer/testnet/tx/e19280051da855ceb27e31b15e1304c205a43dd56f6c63d28193862364e4e443) |
| **On-Chain ML-DSA-65 Verification (`verify_pq_signature`)** | `c6d52eff62dd886d09bd2735f3b40d58834df5c62a0155e368be3ee776c4899c` | [Stellar Expert](https://stellar.expert/explorer/testnet/tx/c6d52eff62dd886d09bd2735f3b40d58834df5c62a0155e368be3ee776c4899c) |
| **PurePQ QORVA Vault (Post-Q-Day Recovered)** | `CDP5BCB4LIMVZ3WNBZ4UVPISMQDCDB2VGK3IQEHYUTVL64WERBQE3IBS` | [Stellar Lab](https://lab.stellar.org/r/testnet/contract/CDP5BCB4LIMVZ3WNBZ4UVPISMQDCDB2VGK3IQEHYUTVL64WERBQE3IBS) |
| **PurePQ Vault Deploy Tx** | `af5ad6895d789074fc42b88ac1269a23485226479be8d82121b7f0d873eeeaf6` | [Stellar Expert](https://stellar.expert/explorer/testnet/tx/af5ad6895d789074fc42b88ac1269a23485226479be8d82121b7f0d873eeeaf6) |
| **Live ML-DSA-87 Q-Day Emergency Failover Tx** | `942e032ad8e181e977fc13f25bf3e5913e7b18542304b18acc34649e11f9487f` | [Stellar Expert](https://stellar.expert/explorer/testnet/tx/942e032ad8e181e977fc13f25bf3e5913e7b18542304b18acc34649e11f9487f) |

- **WASM Hash:** `88a0445f0d68f69d8b84f85c87809d2a6f0f5eb9e52f5d24cddbc4f4fa02fabf`
- **FIPS 204 Context String:** `QORVA-VAULT-V1`

---

## Repository Structure

```text
.
├── Cargo.toml                        # Rust workspace (contract + CLI)
├── contracts/
│   └── qorva-vault/                  # Soroban Protocol 30 smart account (soroban-sdk 30.0.0)
│       └── src/
│           ├── lib.rs                # __constructor, __check_auth, Q-Day failover, tiered policy
│           ├── types.rs              # SecurityMode, PqLevel, QorvaSignature, VaultStatus
│           ├── storage.rs            # Instance storage & TTL management
│           ├── errors.rs             # Typed #[contracterror] enum
│           └── test.rs               # 5 real ML-DSA-44/65/87 + Ed25519 + Failover tests
├── cli/
│   └── qorva-cli/                    # Rust CLI for ML-DSA keygen, signing, and failover payloads
├── scripts/
│   └── deploy-testnet.ps1            # One-command Testnet deployment script
└── web/                              # Live Testnet Vault Inspector & Browser ML-DSA Lab (Vite + React + TS)
```

---

## How to Run

### Prerequisites
- **Node.js 22.12+** (tested on `v22.20.0`)
- **Rust stable** + `wasm32v1-none` target (for building/testing the contract and CLI)
- **Stellar CLI 30.0.1** (for deploying or invoking contracts on Testnet)

No secrets or `.env` files are required to run the web dashboard or unit tests.

### 1. Start the Web Vault Dashboard (Fastest Demo)
```bash
cd web
npm install
npm run dev
```
Open `http://localhost:5173`. The dashboard connects live to **Stellar Testnet Soroban RPC** (`https://soroban-testnet.stellar.org`), queries `get_status()` on both deployed QORVA vaults, and includes a live in-browser **NIST FIPS 204 ML-DSA-44/65/87** keygen & signer lab powered by `@noble/post-quantum`.

### 2. Run the Soroban Smart Contract Tests (Real ML-DSA-44/65/87 + Ed25519)
```bash
cargo test -p qorva-vault -- --nocapture
```

### 3. Build the Protocol 30 WASM Artifact
```bash
stellar contract build --package qorva-vault
```
Produces `target/wasm32v1-none/release/qorva_vault.wasm` (~18.9 KB optimized).

### 4. Generate Keys & Sign with `qorva-cli`
```bash
# Generate a full Ed25519 + ML-DSA-44/65/87 key bundle
cargo run -p qorva-cli -- keygen --out qorva-keys.json

# Inspect key fingerprints
cargo run -p qorva-cli -- inspect --keys qorva-keys.json

# Sign a hex payload with ML-DSA-65 (and optional Ed25519 for Hybrid mode)
cargo run -p qorva-cli -- sign-pq --keys qorva-keys.json --level 65 --message-hex 514f525641 --with-ed25519

# Sign a Q-Day Emergency Failover with the NIST Level 5 ML-DSA-87 Cold Recovery Key
cargo run -p qorva-cli -- sign-failover --keys qorva-keys.json --new-keys qorva-keys-v2.json --contract-id <C...> --nonce 0
```

---

## Implementation Status (Honest Scope)

- **Completed & Verified On-Chain:**
  - Full Soroban Protocol 30 custom smart account (`__check_auth`) with native `ml_dsa_44_verify`, `ml_dsa_65_verify`, `ml_dsa_87_verify`, and `ed25519_verify`.
  - Hybrid mode, PurePQ migration, vault freeze, tiered ML-DSA-44 fast-tier spending policy, operational key rotation, and ML-DSA-87 Q-Day Emergency Failover.
  - 5 unit tests covering real cryptographic signatures (all passing).
  - Rust CLI (`qorva-cli`) for keygen, signing, and failover payload generation.
  - Two live Testnet deployments with verified on-chain ML-DSA-65 verification and ML-DSA-87 Q-Day Failover transactions.
  - Web Vault Dashboard querying live Testnet RPC + in-browser FIPS 204 ML-DSA keygen/signing.
- **Not Yet Implemented (Future Roadmap):**
  - Browser wallet extension integration for directly submitting `__check_auth` signed transfers from the web UI (currently signing & submission of full auth entries is handled via `qorva-cli` + Stellar CLI; the web app performs live RPC inspection and client-side FIPS 204 signing/verification).
  - Protocol 30 muxed contract deposit addresses (`W...`) for multi-subaccount treasury routing.

---

## License

MIT
