#![no_std]

mod errors;
mod storage;
mod types;

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contractevent, contractimpl,
    crypto::Hash,
    symbol_short, Bytes, BytesN, Env, Symbol, TryFromVal, Vec,
};

pub use errors::QorvaError;
pub use types::{
    PqLevel, QorvaSignature, SecurityMode, VaultStatus, ML_DSA_44_PK_LEN, ML_DSA_44_SIG_LEN,
    ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN, ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN, QORVA_CONTEXT,
};

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultActionEvent {
    #[topic]
    pub action_tag: Symbol,
    pub action_count: u64,
    pub memo: Bytes,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PurePqUpgradedEvent {
    pub timestamp: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyUpdatedEvent {
    pub fast_tier_limit: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeysRotatedEvent {
    pub new_pq65_fingerprint: BytesN<32>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultFrozenEvent {
    pub timestamp: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QDayFailoverEvent {
    pub failover_nonce: u64,
    pub new_pq65_fingerprint: BytesN<32>,
}

#[contract]
pub struct QorvaVault;

#[contractimpl]
impl QorvaVault {
    /// Atomically initializes a QORVA Quantum-Resilient Smart Account upon deployment.
    ///
    /// - `ed25519_key`: Optional classical Ed25519 public key (required if `initial_mode == Hybrid`).
    /// - `pq44_key`: Optional ML-DSA-44 public key (1,312 bytes) for low-value fast-tier transfers.
    /// - `pq65_key`: Required primary operational ML-DSA-65 public key (1,952 bytes, NIST Level 3).
    /// - `recovery_pq87_key`: Required cold recovery ML-DSA-87 public key (2,592 bytes, NIST Level 5).
    /// - `initial_mode`: `SecurityMode::Hybrid` or `SecurityMode::PurePq`.
    /// - `fast_tier_limit`: Max single-transfer amount (in stroops) eligible for ML-DSA-44.
    pub fn __constructor(
        env: Env,
        ed25519_key: Option<BytesN<32>>,
        pq44_key: Option<BytesN<1312>>,
        pq65_key: BytesN<1952>,
        recovery_pq87_key: BytesN<2592>,
        initial_mode: SecurityMode,
        fast_tier_limit: i128,
    ) -> Result<(), QorvaError> {
        if fast_tier_limit < 0 {
            return Err(QorvaError::InvalidPolicyLimit);
        }
        if initial_mode == SecurityMode::Hybrid && ed25519_key.is_none() {
            return Err(QorvaError::MissingEd25519Key);
        }

        storage::set_mode(&env, initial_mode);
        storage::set_ed25519_key(&env, ed25519_key);
        storage::set_pq44_key(&env, pq44_key);
        storage::set_pq65_key(&env, &pq65_key);
        storage::set_recovery_pq87_key(&env, &recovery_pq87_key);
        storage::set_fast_tier_limit(&env, fast_tier_limit);
        storage::set_action_count(&env, 0);
        storage::set_failover_nonce(&env, 0);
        storage::set_qday_triggered_at(&env, 0);
        storage::set_created_at(&env, env.ledger().timestamp());
        storage::extend_instance_ttl(&env);

        Ok(())
    }

    /// Returns the full cryptographic posture and telemetry of this QORVA vault.
    pub fn get_status(env: Env) -> Result<VaultStatus, QorvaError> {
        let mode = storage::get_mode(&env).ok_or(QorvaError::NotInitialized)?;
        let pq65 = storage::get_pq65_key(&env).ok_or(QorvaError::NotInitialized)?;
        let pq87 = storage::get_recovery_pq87_key(&env).ok_or(QorvaError::NotInitialized)?;
        let pq44 = storage::get_pq44_key(&env);

        let pq65_fp = env.crypto().sha256(&Bytes::from(pq65)).to_bytes();
        let pq87_fp = env.crypto().sha256(&Bytes::from(pq87)).to_bytes();
        let pq44_fp = pq44.map(|k| env.crypto().sha256(&Bytes::from(k)).to_bytes());

        Ok(VaultStatus {
            mode,
            has_ed25519: storage::get_ed25519_key(&env).is_some(),
            has_pq44: pq44_fp.is_some(),
            pq65_fingerprint: pq65_fp,
            recovery_pq87_fingerprint: pq87_fp,
            pq44_fingerprint: pq44_fp,
            fast_tier_limit: storage::get_fast_tier_limit(&env),
            action_count: storage::get_action_count(&env),
            failover_nonce: storage::get_failover_nonce(&env),
            qday_triggered_at: storage::get_qday_triggered_at(&env),
            created_at: storage::get_created_at(&env),
        })
    }

    /// Computes the exact 32-byte digest that the ML-DSA-87 Cold Recovery Key must sign
    /// to execute `trigger_qday_failover`.
    ///
    /// Format: `SHA256("QORVA:QDAY_FAILOVER:V1:" || contract_id_strkey_56B || nonce_u64_be || SHA256(new_pq65_key))`
    pub fn compute_failover_digest(
        env: Env,
        nonce: u64,
        new_pq65_key: BytesN<1952>,
    ) -> BytesN<32> {
        let mut payload = Bytes::from_slice(&env, b"QORVA:QDAY_FAILOVER:V1:");
        let mut contract_str = [0u8; 56];
        env.current_contract_address()
            .to_string()
            .copy_into_slice(&mut contract_str);
        payload.extend_from_slice(&contract_str);
        payload.extend_from_slice(&nonce.to_be_bytes());
        let new_key_hash = env.crypto().sha256(&Bytes::from(new_pq65_key)).to_bytes();
        payload.append(&Bytes::from(new_key_hash));
        env.crypto().sha256(&payload).to_bytes()
    }

    /// Executes an authenticated self-authorized vault action (requires `__check_auth`).
    /// Useful for verifiable on-chain treasury checkpoints, attestations, and live protocol demos.
    pub fn execute_vault_action(
        env: Env,
        action_tag: Symbol,
        memo: Bytes,
    ) -> Result<u64, QorvaError> {
        env.current_contract_address().require_auth();
        storage::extend_instance_ttl(&env);

        let next_count = storage::get_action_count(&env) + 1;
        storage::set_action_count(&env, next_count);

        VaultActionEvent {
            action_tag,
            action_count: next_count,
            memo,
        }
        .publish(&env);
        Ok(next_count)
    }

    /// Permanently migrates the vault from `Hybrid` mode to `PurePq` mode and revokes Ed25519.
    /// Requires full smart account authorization (`__check_auth` with ML-DSA-65/87).
    pub fn upgrade_to_pure_pq(env: Env) -> Result<(), QorvaError> {
        env.current_contract_address().require_auth();
        let mode = storage::get_mode(&env).ok_or(QorvaError::NotInitialized)?;
        if mode == SecurityMode::PurePq {
            return Err(QorvaError::AlreadyPurePq);
        }

        storage::set_mode(&env, SecurityMode::PurePq);
        storage::set_ed25519_key(&env, None);
        storage::extend_instance_ttl(&env);

        PurePqUpgradedEvent {
            timestamp: env.ledger().timestamp(),
        }
        .publish(&env);
        Ok(())
    }

    /// Updates the fast-tier single-transfer limit (in stroops) eligible for ML-DSA-44.
    /// Requires full smart account authorization (`__check_auth` with ML-DSA-65/87).
    pub fn update_policy(env: Env, new_fast_tier_limit: i128) -> Result<(), QorvaError> {
        env.current_contract_address().require_auth();
        if new_fast_tier_limit < 0 {
            return Err(QorvaError::InvalidPolicyLimit);
        }

        storage::set_fast_tier_limit(&env, new_fast_tier_limit);
        storage::extend_instance_ttl(&env);

        PolicyUpdatedEvent {
            fast_tier_limit: new_fast_tier_limit,
        }
        .publish(&env);
        Ok(())
    }

    /// Rotates operational keys (Ed25519 if still in Hybrid mode, ML-DSA-44, and ML-DSA-65).
    /// Requires full smart account authorization (`__check_auth` with ML-DSA-65/87).
    pub fn rotate_operational_keys(
        env: Env,
        new_ed25519_key: Option<BytesN<32>>,
        new_pq44_key: Option<BytesN<1312>>,
        new_pq65_key: BytesN<1952>,
    ) -> Result<(), QorvaError> {
        env.current_contract_address().require_auth();
        let mode = storage::get_mode(&env).ok_or(QorvaError::NotInitialized)?;
        if mode == SecurityMode::Hybrid && new_ed25519_key.is_none() {
            return Err(QorvaError::MissingEd25519Key);
        }

        if mode == SecurityMode::Hybrid {
            storage::set_ed25519_key(&env, new_ed25519_key);
        } else {
            storage::set_ed25519_key(&env, None);
        }
        storage::set_pq44_key(&env, new_pq44_key);
        storage::set_pq65_key(&env, &new_pq65_key);
        storage::extend_instance_ttl(&env);

        let new_fp = env.crypto().sha256(&Bytes::from(new_pq65_key)).to_bytes();
        KeysRotatedEvent {
            new_pq65_fingerprint: new_fp,
        }
        .publish(&env);
        Ok(())
    }

    /// Freezes operational signing on the vault immediately; only Q-Day ML-DSA-87 recovery can unlock.
    pub fn freeze_vault(env: Env) -> Result<(), QorvaError> {
        env.current_contract_address().require_auth();
        storage::set_mode(&env, SecurityMode::Frozen);
        storage::extend_instance_ttl(&env);

        VaultFrozenEvent {
            timestamp: env.ledger().timestamp(),
        }
        .publish(&env);
        Ok(())
    }

    /// **Q-Day Emergency Failover**:
    /// Bypasses potentially compromised operational keys (Ed25519 / ML-DSA-65) and authenticates
    /// directly via the pre-registered **NIST Level 5 ML-DSA-87 Cold Recovery Key**.
    ///
    /// Atomically:
    /// 1. Verifies the ML-DSA-87 signature over `compute_failover_digest(nonce, new_pq65_key)`.
    /// 2. Revokes Ed25519 permanently.
    /// 3. Transitions the vault into `SecurityMode::PurePq`.
    /// 4. Installs fresh `new_pq65_key` (and optional `new_pq44_key`).
    /// 5. Increments `failover_nonce` and records `qday_triggered_at`.
    pub fn trigger_qday_failover(
        env: Env,
        new_pq65_key: BytesN<1952>,
        new_pq44_key: Option<BytesN<1312>>,
        expected_nonce: u64,
        recovery_sig_87: BytesN<4627>,
    ) -> Result<(), QorvaError> {
        let current_nonce = storage::get_failover_nonce(&env);
        if expected_nonce != current_nonce {
            return Err(QorvaError::InvalidFailoverNonce);
        }

        let recovery_pk = storage::get_recovery_pq87_key(&env).ok_or(QorvaError::NotInitialized)?;
        let digest = Self::compute_failover_digest(env.clone(), current_nonce, new_pq65_key.clone());
        let ctx = Bytes::from_slice(&env, QORVA_CONTEXT);

        // Traps/panics if the ML-DSA-87 signature is invalid.
        env.crypto().ml_dsa_87_verify(
            &recovery_pk,
            &Bytes::from(digest),
            &recovery_sig_87,
            &ctx,
        );

        storage::set_ed25519_key(&env, None);
        storage::set_mode(&env, SecurityMode::PurePq);
        storage::set_pq65_key(&env, &new_pq65_key);
        storage::set_pq44_key(&env, new_pq44_key);
        storage::set_failover_nonce(&env, current_nonce + 1);
        storage::set_qday_triggered_at(&env, env.ledger().timestamp());
        storage::extend_instance_ttl(&env);

        let new_fp = env.crypto().sha256(&Bytes::from(new_pq65_key)).to_bytes();
        QDayFailoverEvent {
            failover_nonce: current_nonce + 1,
            new_pq65_fingerprint: new_fp,
        }
        .publish(&env);
        Ok(())
    }

    /// Standalone on-chain NIST FIPS 204 verification diagnostic against this vault's registered keys.
    /// Useful for judges and clients to test Protocol 30 ML-DSA-44 / 65 / 87 host functions directly.
    pub fn verify_pq_signature(
        env: Env,
        level: PqLevel,
        message: Bytes,
        signature: Bytes,
    ) -> Result<bool, QorvaError> {
        verify_vault_pq(&env, level, &message, &signature)?;
        Ok(true)
    }
}

#[contractimpl]
impl CustomAccountInterface for QorvaVault {
    type Signature = QorvaSignature;
    type Error = QorvaError;

    #[allow(non_snake_case)]
    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signatures: QorvaSignature,
        auth_contexts: Vec<Context>,
    ) -> Result<(), QorvaError> {
        let mode = storage::get_mode(&env).ok_or(QorvaError::NotInitialized)?;
        if mode == SecurityMode::Frozen {
            return Err(QorvaError::VaultLocked);
        }

        let payload_bytes = Bytes::from(signature_payload.to_bytes());

        // 1. Enforce tiered post-quantum security policy based on auth_contexts.
        if signatures.pq_level == PqLevel::MlDsa44 {
            let fast_limit = storage::get_fast_tier_limit(&env);
            if !is_fast_tier_eligible(&env, &auth_contexts, fast_limit) {
                return Err(QorvaError::InsufficientSecurityTier);
            }
        }

        // 2. If in Hybrid mode, verify classical Ed25519 signature first.
        if mode == SecurityMode::Hybrid {
            let ed_pk = storage::get_ed25519_key(&env).ok_or(QorvaError::MissingEd25519Key)?;
            let ed_sig = signatures
                .ed25519_sig
                .ok_or(QorvaError::MissingHybridSignature)?;
            env.crypto().ed25519_verify(&ed_pk, &payload_bytes, &ed_sig);
        }

        // 3. Always verify the NIST FIPS 204 ML-DSA post-quantum signature via Protocol 30 host functions.
        verify_vault_pq(&env, signatures.pq_level, &payload_bytes, &signatures.pq_sig)?;

        Ok(())
    }
}

/// Checks whether the invocation qualifies for fast-tier ML-DSA-44 authorization:
/// - Single contract invocation
/// - Target is NOT the vault contract itself (admin calls always require ML-DSA-65/87)
/// - Function is `transfer(from, to, amount)` with `0 <= amount <= fast_tier_limit`
fn is_fast_tier_eligible(env: &Env, auth_contexts: &Vec<Context>, fast_limit: i128) -> bool {
    if fast_limit <= 0 || auth_contexts.len() != 1 {
        return false;
    }
    let Some(Context::Contract(ctx)) = auth_contexts.get(0) else {
        return false;
    };
    if ctx.contract == env.current_contract_address() {
        return false;
    }
    if ctx.fn_name != symbol_short!("transfer") || ctx.args.len() < 3 {
        return false;
    }
    let Some(amount_val) = ctx.args.get(2) else {
        return false;
    };
    match i128::try_from_val(env, &amount_val) {
        Ok(amount) => amount >= 0 && amount <= fast_limit,
        Err(_) => false,
    }
}

/// Dispatches native Stellar Protocol 30 (CAP-0087) ML-DSA host verification.
fn verify_vault_pq(
    env: &Env,
    level: PqLevel,
    message: &Bytes,
    signature: &Bytes,
) -> Result<(), QorvaError> {
    let ctx = Bytes::from_slice(env, QORVA_CONTEXT);

    match level {
        PqLevel::MlDsa44 => {
            let pk = storage::get_pq44_key(env).ok_or(QorvaError::MissingPq44Key)?;
            let sig: BytesN<ML_DSA_44_SIG_LEN> = signature
                .clone()
                .try_into()
                .map_err(|_| QorvaError::InvalidSignatureLength)?;
            env.crypto().ml_dsa_44_verify(&pk, message, &sig, &ctx);
        }
        PqLevel::MlDsa65 => {
            let pk = storage::get_pq65_key(env).ok_or(QorvaError::NotInitialized)?;
            let sig: BytesN<ML_DSA_65_SIG_LEN> = signature
                .clone()
                .try_into()
                .map_err(|_| QorvaError::InvalidSignatureLength)?;
            env.crypto().ml_dsa_65_verify(&pk, message, &sig, &ctx);
        }
        PqLevel::MlDsa87 => {
            let pk = storage::get_recovery_pq87_key(env).ok_or(QorvaError::NotInitialized)?;
            let sig: BytesN<ML_DSA_87_SIG_LEN> = signature
                .clone()
                .try_into()
                .map_err(|_| QorvaError::InvalidSignatureLength)?;
            env.crypto().ml_dsa_87_verify(&pk, message, &sig, &ctx);
        }
    }

    Ok(())
}

#[cfg(test)]
mod test;
