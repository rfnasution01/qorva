use std::fs;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
use ml_dsa::{ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const QORVA_CONTEXT: &[u8] = b"QORVA-VAULT-V1";

#[derive(Parser)]
#[command(
    name = "qorva-cli",
    version,
    about = "QORVA — Quantum-Resilient Vault Architecture CLI for Stellar Protocol 30 (ML-DSA / FIPS 204)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a complete QORVA key bundle (Ed25519 + ML-DSA-44 + ML-DSA-65 + ML-DSA-87).
    Keygen {
        /// Output JSON file path for the generated key bundle.
        #[arg(long, default_value = "qorva-keys.json")]
        out: PathBuf,
        /// Optional label for this key bundle (e.g. "primary" or "rotated-v2").
        #[arg(long, default_value = "primary")]
        label: String,
    },
    /// Inspect key fingerprints, byte lengths, and Stellar CLI deploy arguments.
    Inspect {
        /// Path to a QORVA key bundle JSON file.
        #[arg(long, default_value = "qorva-keys.json")]
        keys: PathBuf,
    },
    /// Sign a message/payload (hex) using NIST FIPS 204 ML-DSA (44/65/87) with context "QORVA-VAULT-V1".
    SignPq {
        /// Path to a QORVA key bundle JSON file.
        #[arg(long, default_value = "qorva-keys.json")]
        keys: PathBuf,
        /// ML-DSA security tier: 44, 65, or 87.
        #[arg(long, default_value_t = 65)]
        level: u32,
        /// Message bytes in hex (e.g. 32-byte Soroban signature_payload or arbitrary message).
        #[arg(long)]
        message_hex: String,
        /// Also produce a classical Ed25519 signature (for Hybrid mode).
        #[arg(long, default_value_t = false)]
        with_ed25519: bool,
    },
    /// Sign a Q-Day Emergency Failover payload using the NIST Level 5 ML-DSA-87 Cold Recovery Key.
    SignFailover {
        /// Path to the vault's original key bundle containing the ML-DSA-87 Cold Recovery Key.
        #[arg(long)]
        keys: PathBuf,
        /// Path to the newly generated key bundle whose ML-DSA-65 (and ML-DSA-44) key will take over.
        #[arg(long)]
        new_keys: PathBuf,
        /// Deployed QORVA vault contract ID (56-char C... strkey).
        #[arg(long)]
        contract_id: String,
        /// Expected failover nonce on-chain (starts at 0).
        #[arg(long, default_value_t = 0)]
        nonce: u64,
    },
}

#[derive(Serialize, Deserialize, Debug)]
struct KeyBundle {
    protocol: String,
    context: String,
    label: String,
    ed25519: KeyPairHex,
    ml_dsa_44: KeyPairHex,
    ml_dsa_65: KeyPairHex,
    ml_dsa_87_recovery: KeyPairHex,
}

#[derive(Serialize, Deserialize, Debug)]
struct KeyPairHex {
    algorithm: String,
    nist_level: String,
    seed_hex: String,
    public_key_hex: String,
    public_key_bytes: usize,
    fingerprint_sha256: String,
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn random_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    seed
}

fn decode_seed(hex_str: &str) -> [u8; 32] {
    let bytes = hex::decode(hex_str).expect("invalid hex seed");
    bytes
        .try_into()
        .expect("seed must be exactly 32 bytes (64 hex chars)")
}

fn generate_bundle(label: String) -> KeyBundle {
    let ed_seed = random_seed();
    let ed_sk = EdSigningKey::from_bytes(&ed_seed);
    let ed_pk = ed_sk.verifying_key().to_bytes();

    let s44 = random_seed();
    let sk44 = ExpandedSigningKey::<MlDsa44>::from_seed(&s44.into());
    let pk44 = sk44.verifying_key().encode();

    let s65 = random_seed();
    let sk65 = ExpandedSigningKey::<MlDsa65>::from_seed(&s65.into());
    let pk65 = sk65.verifying_key().encode();

    let s87 = random_seed();
    let sk87 = ExpandedSigningKey::<MlDsa87>::from_seed(&s87.into());
    let pk87 = sk87.verifying_key().encode();

    KeyBundle {
        protocol: "QORVA-V1".to_string(),
        context: String::from_utf8_lossy(QORVA_CONTEXT).to_string(),
        label,
        ed25519: KeyPairHex {
            algorithm: "Ed25519".to_string(),
            nist_level: "Classical (128-bit pre-quantum)".to_string(),
            seed_hex: hex::encode(ed_seed),
            public_key_hex: hex::encode(ed_pk),
            public_key_bytes: ed_pk.len(),
            fingerprint_sha256: sha256_hex(&ed_pk),
        },
        ml_dsa_44: KeyPairHex {
            algorithm: "ML-DSA-44 (FIPS 204)".to_string(),
            nist_level: "NIST Category 2 (Fast Tier)".to_string(),
            seed_hex: hex::encode(s44),
            public_key_hex: hex::encode(pk44.as_slice()),
            public_key_bytes: pk44.len(),
            fingerprint_sha256: sha256_hex(pk44.as_slice()),
        },
        ml_dsa_65: KeyPairHex {
            algorithm: "ML-DSA-65 (FIPS 204)".to_string(),
            nist_level: "NIST Category 3 (Primary Vault)".to_string(),
            seed_hex: hex::encode(s65),
            public_key_hex: hex::encode(pk65.as_slice()),
            public_key_bytes: pk65.len(),
            fingerprint_sha256: sha256_hex(pk65.as_slice()),
        },
        ml_dsa_87_recovery: KeyPairHex {
            algorithm: "ML-DSA-87 (FIPS 204)".to_string(),
            nist_level: "NIST Category 5 (Q-Day Cold Recovery)".to_string(),
            seed_hex: hex::encode(s87),
            public_key_hex: hex::encode(pk87.as_slice()),
            public_key_bytes: pk87.len(),
            fingerprint_sha256: sha256_hex(pk87.as_slice()),
        },
    }
}

fn load_bundle(path: &PathBuf) -> KeyBundle {
    let raw = fs::read_to_string(path).expect("failed to read key bundle JSON");
    serde_json::from_str(&raw).expect("invalid QORVA key bundle JSON")
}

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::Keygen { out, label } => {
            let bundle = generate_bundle(label);
            let json = serde_json::to_string_pretty(&bundle).expect("serialize bundle");
            fs::write(&out, json).expect("write key bundle file");

            println!("QORVA Key Bundle generated -> {}", out.display());
            println!("  Ed25519 (32B)     fp: {}", &bundle.ed25519.fingerprint_sha256[..16]);
            println!("  ML-DSA-44 (1312B) fp: {}", &bundle.ml_dsa_44.fingerprint_sha256[..16]);
            println!("  ML-DSA-65 (1952B) fp: {}", &bundle.ml_dsa_65.fingerprint_sha256[..16]);
            println!("  ML-DSA-87 (2592B) fp: {}", &bundle.ml_dsa_87_recovery.fingerprint_sha256[..16]);
            println!("\nWARNING: Keep {} secret and never commit it to Git.", out.display());
        }

        Commands::Inspect { keys } => {
            let b = load_bundle(&keys);
            println!("QORVA Bundle: {} ({})", b.label, b.protocol);
            println!("  Context: {}", b.context);
            println!("  Ed25519     [{} B] sha256={}", b.ed25519.public_key_bytes, b.ed25519.fingerprint_sha256);
            println!("  ML-DSA-44   [{} B] sha256={}", b.ml_dsa_44.public_key_bytes, b.ml_dsa_44.fingerprint_sha256);
            println!("  ML-DSA-65   [{} B] sha256={}", b.ml_dsa_65.public_key_bytes, b.ml_dsa_65.fingerprint_sha256);
            println!("  ML-DSA-87   [{} B] sha256={}", b.ml_dsa_87_recovery.public_key_bytes, b.ml_dsa_87_recovery.fingerprint_sha256);
        }

        Commands::SignPq {
            keys,
            level,
            message_hex,
            with_ed25519,
        } => {
            let b = load_bundle(&keys);
            let msg = hex::decode(message_hex.trim_start_matches("0x"))
                .expect("invalid --message-hex");

            let (pq_level_name, pq_sig_hex) = match level {
                44 => {
                    let sk = ExpandedSigningKey::<MlDsa44>::from_seed(&decode_seed(&b.ml_dsa_44.seed_hex).into());
                    let sig = sk.sign_deterministic(&msg, QORVA_CONTEXT).expect("sign ml-dsa-44");
                    ("MlDsa44", hex::encode(sig.encode().as_slice()))
                }
                65 => {
                    let sk = ExpandedSigningKey::<MlDsa65>::from_seed(&decode_seed(&b.ml_dsa_65.seed_hex).into());
                    let sig = sk.sign_deterministic(&msg, QORVA_CONTEXT).expect("sign ml-dsa-65");
                    ("MlDsa65", hex::encode(sig.encode().as_slice()))
                }
                87 => {
                    let sk = ExpandedSigningKey::<MlDsa87>::from_seed(&decode_seed(&b.ml_dsa_87_recovery.seed_hex).into());
                    let sig = sk.sign_deterministic(&msg, QORVA_CONTEXT).expect("sign ml-dsa-87");
                    ("MlDsa87", hex::encode(sig.encode().as_slice()))
                }
                _ => panic!("--level must be 44, 65, or 87"),
            };

            let ed_sig_hex = if with_ed25519 {
                let ed_sk = EdSigningKey::from_bytes(&decode_seed(&b.ed25519.seed_hex));
                let sig = ed_sk.sign(&msg);
                Some(hex::encode(sig.to_bytes()))
            } else {
                None
            };

            let out = serde_json::json!({
                "context": "QORVA-VAULT-V1",
                "pq_level": pq_level_name,
                "pq_sig_bytes": pq_sig_hex.len() / 2,
                "pq_sig_hex": pq_sig_hex,
                "ed25519_sig_hex": ed_sig_hex,
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
        }

        Commands::SignFailover {
            keys,
            new_keys,
            contract_id,
            nonce,
        } => {
            assert_eq!(
                contract_id.len(),
                56,
                "contract_id must be a 56-character Stellar C... strkey"
            );
            let old_b = load_bundle(&keys);
            let new_b = load_bundle(&new_keys);

            let new_pq65_bytes = hex::decode(&new_b.ml_dsa_65.public_key_hex).expect("new pq65 hex");
            let mut key_hasher = Sha256::new();
            key_hasher.update(&new_pq65_bytes);
            let new_key_hash = key_hasher.finalize();

            let mut payload = Vec::new();
            payload.extend_from_slice(b"QORVA:QDAY_FAILOVER:V1:");
            payload.extend_from_slice(contract_id.as_bytes());
            payload.extend_from_slice(&nonce.to_be_bytes());
            payload.extend_from_slice(&new_key_hash);

            let mut digest_hasher = Sha256::new();
            digest_hasher.update(&payload);
            let digest = digest_hasher.finalize();

            let sk87 = ExpandedSigningKey::<MlDsa87>::from_seed(
                &decode_seed(&old_b.ml_dsa_87_recovery.seed_hex).into(),
            );
            let sig87 = sk87
                .sign_deterministic(&digest, QORVA_CONTEXT)
                .expect("sign ml-dsa-87 failover");
            let sig87_hex = hex::encode(sig87.encode().as_slice());

            let out = serde_json::json!({
                "contract_id": contract_id,
                "expected_nonce": nonce,
                "failover_digest_hex": hex::encode(digest),
                "new_pq65_key_hex": new_b.ml_dsa_65.public_key_hex,
                "new_pq44_key_hex": new_b.ml_dsa_44.public_key_hex,
                "recovery_sig_87_bytes": sig87_hex.len() / 2,
                "recovery_sig_87_hex": sig87_hex,
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
        }
    }
}
