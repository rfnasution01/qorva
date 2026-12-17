use soroban_sdk::{contracttype, BytesN, Env};

use crate::types::SecurityMode;

const INSTANCE_LIFETIME_THRESHOLD: u32 = 17_280; // ~1 day
const INSTANCE_BUMP_AMOUNT: u32 = 518_400; // ~30 days

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Mode,
    Ed25519Key,
    Pq44Key,
    Pq65Key,
    RecoveryPq87Key,
    FastTierLimit,
    ActionCount,
    FailoverNonce,
    QDayTriggeredAt,
    CreatedAt,
}

pub fn extend_instance_ttl(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
}

pub fn get_mode(env: &Env) -> Option<SecurityMode> {
    env.storage().instance().get(&DataKey::Mode)
}

pub fn set_mode(env: &Env, mode: SecurityMode) {
    env.storage().instance().set(&DataKey::Mode, &mode);
}

pub fn get_ed25519_key(env: &Env) -> Option<BytesN<32>> {
    env.storage().instance().get(&DataKey::Ed25519Key)
}

pub fn set_ed25519_key(env: &Env, key: Option<BytesN<32>>) {
    match key {
        Some(k) => env.storage().instance().set(&DataKey::Ed25519Key, &k),
        None => env.storage().instance().remove(&DataKey::Ed25519Key),
    }
}

pub fn get_pq44_key(env: &Env) -> Option<BytesN<1312>> {
    env.storage().instance().get(&DataKey::Pq44Key)
}

pub fn set_pq44_key(env: &Env, key: Option<BytesN<1312>>) {
    match key {
        Some(k) => env.storage().instance().set(&DataKey::Pq44Key, &k),
        None => env.storage().instance().remove(&DataKey::Pq44Key),
    }
}

pub fn get_pq65_key(env: &Env) -> Option<BytesN<1952>> {
    env.storage().instance().get(&DataKey::Pq65Key)
}

pub fn set_pq65_key(env: &Env, key: &BytesN<1952>) {
    env.storage().instance().set(&DataKey::Pq65Key, key);
}

pub fn get_recovery_pq87_key(env: &Env) -> Option<BytesN<2592>> {
    env.storage().instance().get(&DataKey::RecoveryPq87Key)
}

pub fn set_recovery_pq87_key(env: &Env, key: &BytesN<2592>) {
    env.storage().instance().set(&DataKey::RecoveryPq87Key, key);
}

pub fn get_fast_tier_limit(env: &Env) -> i128 {
    env.storage()
        .instance()
        .get(&DataKey::FastTierLimit)
        .unwrap_or(0)
}

pub fn set_fast_tier_limit(env: &Env, limit: i128) {
    env.storage().instance().set(&DataKey::FastTierLimit, &limit);
}

pub fn get_action_count(env: &Env) -> u64 {
    env.storage()
        .instance()
        .get(&DataKey::ActionCount)
        .unwrap_or(0)
}

pub fn set_action_count(env: &Env, count: u64) {
    env.storage().instance().set(&DataKey::ActionCount, &count);
}

pub fn get_failover_nonce(env: &Env) -> u64 {
    env.storage()
        .instance()
        .get(&DataKey::FailoverNonce)
        .unwrap_or(0)
}

pub fn set_failover_nonce(env: &Env, nonce: u64) {
    env.storage().instance().set(&DataKey::FailoverNonce, &nonce);
}

pub fn get_qday_triggered_at(env: &Env) -> u64 {
    env.storage()
        .instance()
        .get(&DataKey::QDayTriggeredAt)
        .unwrap_or(0)
}

pub fn set_qday_triggered_at(env: &Env, ts: u64) {
    env.storage()
        .instance()
        .set(&DataKey::QDayTriggeredAt, &ts);
}

pub fn get_created_at(env: &Env) -> u64 {
    env.storage()
        .instance()
        .get(&DataKey::CreatedAt)
        .unwrap_or(0)
}

pub fn set_created_at(env: &Env, ts: u64) {
    env.storage().instance().set(&DataKey::CreatedAt, &ts);
}
