use soroban_sdk::contracterror;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum QorvaError {
    /// Vault has not been initialized.
    NotInitialized = 1,
    /// Hybrid mode requires an Ed25519 key to be configured.
    MissingEd25519Key = 2,
    /// Hybrid mode requires both Ed25519 and ML-DSA signatures.
    MissingHybridSignature = 3,
    /// Required ML-DSA-44 key is not configured on this vault.
    MissingPq44Key = 4,
    /// Provided signature bytes do not match the required NIST FIPS 204 length.
    InvalidSignatureLength = 5,
    /// Operation requires ML-DSA-65 or ML-DSA-87 security tier (fast-tier ML-DSA-44 not allowed).
    InsufficientSecurityTier = 6,
    /// Vault is already in Pure Post-Quantum mode.
    AlreadyPurePq = 7,
    /// Invalid failover nonce (replay protection).
    InvalidFailoverNonce = 8,
    /// Fast-tier spending limit must be non-negative.
    InvalidPolicyLimit = 9,
    /// Vault is locked and only accepts Q-Day recovery.
    VaultLocked = 10,
}
