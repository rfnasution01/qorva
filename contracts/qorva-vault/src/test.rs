#![cfg(test)]

extern crate std;

use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
use ml_dsa::{ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87};
use soroban_sdk::{
    auth::{Context, ContractContext},
    symbol_short,
    testutils::{Address as _, Ledger as _},
    vec, Address, Bytes, BytesN, Env, IntoVal, Val,
};

use crate::{
    PqLevel, QorvaError, QorvaSignature, QorvaVault, QorvaVaultClient, SecurityMode, QORVA_CONTEXT,
};

struct TestKeyBundle {
    ed_sk: EdSigningKey,
    ed_pk: BytesN<32>,
    pq44_sk: ExpandedSigningKey<MlDsa44>,
    pq44_pk: BytesN<1312>,
    pq65_sk: ExpandedSigningKey<MlDsa65>,
    pq65_pk: BytesN<1952>,
    pq87_sk: ExpandedSigningKey<MlDsa87>,
    pq87_pk: BytesN<2592>,
}

fn gen_bundle(env: &Env, seed_byte: u8) -> TestKeyBundle {
    let ed_sk = EdSigningKey::from_bytes(&[seed_byte; 32]);
    let ed_pk = BytesN::from_array(env, &ed_sk.verifying_key().to_bytes());

    let seed44 = [seed_byte.wrapping_add(1); 32].into();
    let pq44_sk = ExpandedSigningKey::<MlDsa44>::from_seed(&seed44);
    let pq44_enc = pq44_sk.verifying_key().encode();
    let pq44_pk = BytesN::from_array(env, pq44_enc.as_slice().try_into().unwrap());

    let seed65 = [seed_byte.wrapping_add(2); 32].into();
    let pq65_sk = ExpandedSigningKey::<MlDsa65>::from_seed(&seed65);
    let pq65_enc = pq65_sk.verifying_key().encode();
    let pq65_pk = BytesN::from_array(env, pq65_enc.as_slice().try_into().unwrap());

    let seed87 = [seed_byte.wrapping_add(3); 32].into();
    let pq87_sk = ExpandedSigningKey::<MlDsa87>::from_seed(&seed87);
    let pq87_enc = pq87_sk.verifying_key().encode();
    let pq87_pk = BytesN::from_array(env, pq87_enc.as_slice().try_into().unwrap());

    TestKeyBundle {
        ed_sk,
        ed_pk,
        pq44_sk,
        pq44_pk,
        pq65_sk,
        pq65_pk,
        pq87_sk,
        pq87_pk,
    }
}

fn sign_ed(env: &Env, sk: &EdSigningKey, payload: &[u8; 32]) -> BytesN<64> {
    let sig = sk.sign(payload);
    BytesN::from_array(env, &sig.to_bytes())
}

fn sign_pq44(env: &Env, sk: &ExpandedSigningKey<MlDsa44>, msg: &[u8]) -> Bytes {
    let sig = sk.sign_deterministic(msg, QORVA_CONTEXT).unwrap();
    Bytes::from_slice(env, sig.encode().as_slice())
}

fn sign_pq65(env: &Env, sk: &ExpandedSigningKey<MlDsa65>, msg: &[u8]) -> Bytes {
    let sig = sk.sign_deterministic(msg, QORVA_CONTEXT).unwrap();
    Bytes::from_slice(env, sig.encode().as_slice())
}

fn sign_pq87(env: &Env, sk: &ExpandedSigningKey<MlDsa87>, msg: &[u8]) -> BytesN<4627> {
    let sig = sk.sign_deterministic(msg, QORVA_CONTEXT).unwrap();
    BytesN::from_array(env, sig.encode().as_slice().try_into().unwrap())
}

fn deploy_hybrid_vault<'a>(
    env: &'a Env,
    keys: &TestKeyBundle,
    fast_tier_limit: i128,
) -> (Address, QorvaVaultClient<'a>) {
    let addr = env.register(
        QorvaVault,
        (
            Some(keys.ed_pk.clone()),
            Some(keys.pq44_pk.clone()),
            keys.pq65_pk.clone(),
            keys.pq87_pk.clone(),
            SecurityMode::Hybrid,
            fast_tier_limit,
        ),
    );
    let client = QorvaVaultClient::new(env, &addr);
    (addr, client)
}

#[test]
fn test_hybrid_mode_check_auth_with_ed25519_and_mldsa65() {
    let env = Env::default();
    let keys = gen_bundle(&env, 7);
    let (vault_addr, client) = deploy_hybrid_vault(&env, &keys, 100_000_000);

    let status = client.get_status();
    assert_eq!(status.mode, SecurityMode::Hybrid);
    assert!(status.has_ed25519);
    assert!(status.has_pq44);
    assert_eq!(status.fast_tier_limit, 100_000_000);

    let payload = [42u8; 32];
    let sig = QorvaSignature {
        ed25519_sig: Some(sign_ed(&env, &keys.ed_sk, &payload)),
        pq_level: PqLevel::MlDsa65,
        pq_sig: sign_pq65(&env, &keys.pq65_sk, &payload),
    };

    let ctx = Context::Contract(ContractContext {
        contract: vault_addr.clone(),
        fn_name: symbol_short!("exec"),
        args: vec![&env],
    });

    env.try_invoke_contract_check_auth::<QorvaError>(
        &vault_addr,
        &BytesN::from_array(&env, &payload),
        sig.into_val(&env),
        &vec![&env, ctx],
    )
    .expect("hybrid Ed25519 + ML-DSA-65 check_auth must succeed");
}

#[test]
fn test_hybrid_mode_rejects_missing_ed25519() {
    let env = Env::default();
    let keys = gen_bundle(&env, 9);
    let (vault_addr, _client) = deploy_hybrid_vault(&env, &keys, 100_000_000);

    let payload = [99u8; 32];
    let sig = QorvaSignature {
        ed25519_sig: None,
        pq_level: PqLevel::MlDsa65,
        pq_sig: sign_pq65(&env, &keys.pq65_sk, &payload),
    };

    let ctx = Context::Contract(ContractContext {
        contract: vault_addr.clone(),
        fn_name: symbol_short!("exec"),
        args: vec![&env],
    });

    let res = env.try_invoke_contract_check_auth::<QorvaError>(
        &vault_addr,
        &BytesN::from_array(&env, &payload),
        sig.into_val(&env),
        &vec![&env, ctx],
    );
    assert!(res.is_err(), "hybrid mode must reject missing Ed25519 signature");
}

#[test]
fn test_tiered_policy_allows_mldsa44_for_small_transfer_and_blocks_high_value() {
    let env = Env::default();
    let keys = gen_bundle(&env, 15);
    let (vault_addr, _client) = deploy_hybrid_vault(&env, &keys, 100_000_000);
    let token_addr = Address::generate(&env);
    let recipient = Address::generate(&env);

    let payload = [55u8; 32];
    let sig_44 = QorvaSignature {
        ed25519_sig: Some(sign_ed(&env, &keys.ed_sk, &payload)),
        pq_level: PqLevel::MlDsa44,
        pq_sig: sign_pq44(&env, &keys.pq44_sk, &payload),
    };

    // 1. Small transfer (50_000_000 <= 100_000_000): ML-DSA-44 allowed
    let small_args: soroban_sdk::Vec<Val> = vec![
        &env,
        vault_addr.into_val(&env),
        recipient.into_val(&env),
        50_000_000i128.into_val(&env),
    ];
    let small_ctx = Context::Contract(ContractContext {
        contract: token_addr.clone(),
        fn_name: symbol_short!("transfer"),
        args: small_args,
    });
    env.try_invoke_contract_check_auth::<QorvaError>(
        &vault_addr,
        &BytesN::from_array(&env, &payload),
        sig_44.clone().into_val(&env),
        &vec![&env, small_ctx],
    )
    .expect("ML-DSA-44 fast tier must succeed for transfer <= limit");

    // 2. High-value transfer (500_000_000 > 100_000_000): ML-DSA-44 must be rejected
    let big_args: soroban_sdk::Vec<Val> = vec![
        &env,
        vault_addr.into_val(&env),
        recipient.into_val(&env),
        500_000_000i128.into_val(&env),
    ];
    let big_ctx = Context::Contract(ContractContext {
        contract: token_addr,
        fn_name: symbol_short!("transfer"),
        args: big_args,
    });
    let res = env.try_invoke_contract_check_auth::<QorvaError>(
        &vault_addr,
        &BytesN::from_array(&env, &payload),
        sig_44.clone().into_val(&env),
        &vec![&env, big_ctx],
    );
    assert!(
        res.is_err(),
        "ML-DSA-44 must be rejected for high-value transfer exceeding fast_tier_limit"
    );

    // 3. Vault self-admin call: ML-DSA-44 must ALWAYS be rejected
    let admin_ctx = Context::Contract(ContractContext {
        contract: vault_addr.clone(),
        fn_name: symbol_short!("policy"),
        args: vec![&env],
    });
    let admin_res = env.try_invoke_contract_check_auth::<QorvaError>(
        &vault_addr,
        &BytesN::from_array(&env, &payload),
        sig_44.into_val(&env),
        &vec![&env, admin_ctx],
    );
    assert!(
        admin_res.is_err(),
        "ML-DSA-44 must never authorize vault self-admin calls"
    );
}

#[test]
fn test_upgrade_to_pure_pq_and_qday_emergency_failover() {
    let env = Env::default();
    env.ledger().with_mut(|l| l.timestamp = 1_797_500_000);
    let keys_v1 = gen_bundle(&env, 21);
    let keys_v2 = gen_bundle(&env, 88);
    let (vault_addr, client) = deploy_hybrid_vault(&env, &keys_v1, 50_000_000);

    // Freeze vault via mock auth (simulating emergency lock by owner)
    env.mock_all_auths();
    client.freeze_vault();
    assert_eq!(client.get_status().mode, SecurityMode::Frozen);

    // While frozen, normal __check_auth must fail even with valid signatures
    let payload = [77u8; 32];
    let sig_v1 = QorvaSignature {
        ed25519_sig: Some(sign_ed(&env, &keys_v1.ed_sk, &payload)),
        pq_level: PqLevel::MlDsa65,
        pq_sig: sign_pq65(&env, &keys_v1.pq65_sk, &payload),
    };
    let ctx = Context::Contract(ContractContext {
        contract: vault_addr.clone(),
        fn_name: symbol_short!("action"),
        args: vec![&env],
    });
    assert!(env
        .try_invoke_contract_check_auth::<QorvaError>(
            &vault_addr,
            &BytesN::from_array(&env, &payload),
            sig_v1.into_val(&env),
            &vec![&env, ctx.clone()],
        )
        .is_err());

    // Execute Q-Day Emergency Failover using NIST Level 5 ML-DSA-87 Cold Recovery Key
    let digest = client.compute_failover_digest(&0u64, &keys_v2.pq65_pk);
    let recovery_sig = sign_pq87(&env, &keys_v1.pq87_sk, &digest.to_array());

    client.trigger_qday_failover(
        &keys_v2.pq65_pk,
        &Some(keys_v2.pq44_pk.clone()),
        &0u64,
        &recovery_sig,
    );

    let after = client.get_status();
    assert_eq!(after.mode, SecurityMode::PurePq);
    assert!(!after.has_ed25519);
    assert_eq!(after.failover_nonce, 1);
    assert_eq!(after.qday_triggered_at, 1_797_500_000);

    // Replay with nonce 0 must fail
    let replay = client.try_trigger_qday_failover(
        &keys_v2.pq65_pk,
        &None,
        &0u64,
        &recovery_sig,
    );
    assert!(replay.is_err(), "replaying failover nonce must fail");

    // Now PurePq __check_auth succeeds with ONLY the newly rotated ML-DSA-65 key (no Ed25519!)
    let sig_v2_pure_pq = QorvaSignature {
        ed25519_sig: None,
        pq_level: PqLevel::MlDsa65,
        pq_sig: sign_pq65(&env, &keys_v2.pq65_sk, &payload),
    };
    env.try_invoke_contract_check_auth::<QorvaError>(
        &vault_addr,
        &BytesN::from_array(&env, &payload),
        sig_v2_pure_pq.into_val(&env),
        &vec![&env, ctx],
    )
    .expect("PurePq mode must authenticate with rotated ML-DSA-65 key and no Ed25519");
}

#[test]
fn test_standalone_verify_pq_signature_all_levels() {
    let env = Env::default();
    let keys = gen_bundle(&env, 33);
    let (_vault_addr, client) = deploy_hybrid_vault(&env, &keys, 10_000_000);

    let msg_bytes = b"QORVA Protocol 30 NIST FIPS 204 Verification";
    let msg = Bytes::from_slice(&env, msg_bytes);

    let s44 = sign_pq44(&env, &keys.pq44_sk, msg_bytes);
    let s65 = sign_pq65(&env, &keys.pq65_sk, msg_bytes);
    let s87 = Bytes::from(sign_pq87(&env, &keys.pq87_sk, msg_bytes));

    assert!(client.verify_pq_signature(&PqLevel::MlDsa44, &msg, &s44));
    assert!(client.verify_pq_signature(&PqLevel::MlDsa65, &msg, &s65));
    assert!(client.verify_pq_signature(&PqLevel::MlDsa87, &msg, &s87));
}
