use soroban_sdk::{contracttype, Bytes, BytesN};

/// FIPS 204 domain separation context string bound to QORVA protocol v1.
pub const QORVA_CONTEXT: &[u8] = b"QORVA-VAULT-V1";

/// NIST FIPS 204 ML-DSA exact key and signature byte sizes.
pub const ML_DSA_44_PK_LEN: usize = 1312;
pub const ML_DSA_44_SIG_LEN: usize = 2420;
pub const ML_DSA_65_PK_LEN: usize = 1952;
pub const ML_DSA_65_SIG_LEN: usize = 3309;
pub const ML_DSA_87_PK_LEN: usize = 2592;
pub const ML_DSA_87_SIG_LEN: usize = 4627;

/// Cryptographic operating mode of a QORVA smart account.
#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum SecurityMode {
    /// Dual-layer security: requires BOTH classical Ed25519 and post-quantum ML-DSA.
    Hybrid = 0,
    /// Full post-quantum security: Ed25519 is revoked; only ML-DSA is accepted.
    PurePq = 1,
    /// Emergency freeze state: only ML-DSA-87 cold recovery can unlock & rotate keys.
    Frozen = 2,
}

/// NIST FIPS 204 security categories supported by Stellar Protocol 30 (CAP-0087).
#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum PqLevel {
    /// ML-DSA-44 (NIST Category 2) — fast tier for low-value daily transfers.
    MlDsa44 = 44,
    /// ML-DSA-65 (NIST Category 3) — primary operational vault security.
    MlDsa65 = 65,
    /// ML-DSA-87 (NIST Category 5) — cold recovery & Q-Day emergency failover.
    MlDsa87 = 87,
}

/// Signature envelope passed to `__check_auth` for QORVA custom account verification.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QorvaSignature {
    /// Classical Ed25519 signature (required in `Hybrid` mode, ignored in `PurePq` mode).
    pub ed25519_sig: Option<BytesN<64>>,
    /// Which ML-DSA parameter set produced `pq_sig`.
    pub pq_level: PqLevel,
    /// Raw FIPS 204 ML-DSA signature bytes (2420, 3309, or 4627 bytes).
    pub pq_sig: Bytes,
}

/// Public, read-only snapshot of a QORVA vault's cryptographic posture and telemetry.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultStatus {
    pub mode: SecurityMode,
    pub has_ed25519: bool,
    pub has_pq44: bool,
    /// SHA-256 fingerprint of the active ML-DSA-65 public key.
    pub pq65_fingerprint: BytesN<32>,
    /// SHA-256 fingerprint of the NIST Level 5 ML-DSA-87 cold recovery key.
    pub recovery_pq87_fingerprint: BytesN<32>,
    /// Optional SHA-256 fingerprint of the ML-DSA-44 fast-tier key.
    pub pq44_fingerprint: Option<BytesN<32>>,
    /// Maximum single-transfer amount (in stroops) eligible for ML-DSA-44 fast tier.
    pub fast_tier_limit: i128,
    /// Number of authenticated vault actions executed.
    pub action_count: u64,
    /// Monotonic nonce preventing replay of Q-Day emergency failover payloads.
    pub failover_nonce: u64,
    /// Ledger timestamp when Q-Day failover was last triggered (0 if never).
    pub qday_triggered_at: u64,
    /// Ledger timestamp when the vault was deployed.
    pub created_at: u64,
}
