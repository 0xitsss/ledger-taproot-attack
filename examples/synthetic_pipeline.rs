//! Build a deterministic synthetic Taproot dataset for end-to-end recovery tests.
//!
//! Every signature is created for a real P2TR key-path transaction, with the
//! BIP341 key-path sighash computed from the transaction and prevout, and then
//! passed through `extract_transaction` so the normal extraction/verification
//! path produces the Parquet records. Three nonce policies are mixed:
//!
//! * canonical weak: `k = 2^b * odd` and the nonce point has even Y;
//! * signed weak: `k = 2^b * odd` and the nonce point has odd Y, so BIP340
//!   signs with `-k`;
//! * ordinary: a random nonce with fewer than 6 zero bits up to sign.
//!
//! The generated scenarios cover a 52-signature key, two 150-signature keys
//! (all biased, and a biased run in the second disjoint window), a signed
//! nonce key, and a 36-signature negative control.

use anyhow::{bail, Context, Result};
use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash as _;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use clap::Parser;
use k256::elliptic_curve::PrimeField;
use k256::Scalar as KScalar;
use num_bigint::{BigInt, Sign};
use num_integer::Integer;
use num_traits::{One, Zero};
use secp256k1::{All, PublicKey, Secp256k1, SecretKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use taproot_audit::extract::{compute_keypath_sighash, extract_transaction, verify_bip340};
use taproot_audit::model::Record;
use taproot_audit::output::{cleanup_runs, merge_shard, prepare_out_dir, RunWriter, RUN_DIR_NAME};
use taproot_audit::verify::{format_fastcheck_summary, verify_dir, FastcheckOptions};

const CURVE_ORDER: [u8; 32] = secp256k1::constants::CURVE_ORDER;

#[derive(Parser, Debug)]
#[command(about = "Generate synthetic Taproot weak-nonce Parquet shards and manifest")]
struct Args {
    /// Output directory for Parquet shards.
    #[arg(long, default_value = "out/synthetic-demo/parquet")]
    out_dir: PathBuf,

    /// Path for the JSON manifest describing keys and expected findings.
    #[arg(long, default_value = "out/synthetic-demo/manifest.json")]
    manifest: PathBuf,

    /// Number of Parquet shards.
    #[arg(long, default_value_t = 4)]
    shards: u16,
}

#[derive(Clone, Copy, Debug)]
enum NoncePolicy {
    Ordinary,
    Canonical(u32),
    Signed(u32),
}

#[derive(Clone, Copy, Debug)]
enum ScenarioKind {
    All(NoncePolicy),
    Window {
        start: usize,
        end: usize,
        policy: NoncePolicy,
    },
}

#[derive(Clone, Copy, Debug)]
struct ExpectedFinding {
    bias_bits: u32,
    m: usize,
    history_signatures: usize,
    biased_signatures: usize,
    stepping_window_index: usize,
}

struct Scenario {
    name: &'static str,
    key_id: u64,
    records: usize,
    kind: ScenarioKind,
    expected: Option<ExpectedFinding>,
}

fn scenarios() -> Vec<Scenario> {
    vec![
        Scenario {
            name: "one_key_52_b6_canonical",
            key_id: 1,
            records: 52,
            kind: ScenarioKind::All(NoncePolicy::Canonical(6)),
            expected: Some(ExpectedFinding {
                bias_bits: 6,
                m: 52,
                history_signatures: 52,
                biased_signatures: 52,
                stepping_window_index: 0,
            }),
        },
        Scenario {
            name: "one_key_150_b6_canonical",
            key_id: 2,
            records: 150,
            kind: ScenarioKind::All(NoncePolicy::Canonical(6)),
            expected: Some(ExpectedFinding {
                bias_bits: 6,
                m: 52,
                history_signatures: 150,
                biased_signatures: 150,
                stepping_window_index: 0,
            }),
        },
        Scenario {
            name: "one_key_150_b8_second_window",
            key_id: 3,
            records: 150,
            kind: ScenarioKind::Window {
                start: 37,
                end: 74,
                policy: NoncePolicy::Canonical(8),
            },
            expected: Some(ExpectedFinding {
                bias_bits: 8,
                m: 37,
                history_signatures: 150,
                biased_signatures: 37,
                stepping_window_index: 37,
            }),
        },
        Scenario {
            name: "one_key_150_b6_signed",
            key_id: 4,
            records: 150,
            kind: ScenarioKind::All(NoncePolicy::Signed(6)),
            expected: Some(ExpectedFinding {
                bias_bits: 6,
                m: 52,
                history_signatures: 150,
                biased_signatures: 150,
                stepping_window_index: 0,
            }),
        },
        Scenario {
            name: "one_key_36_short",
            key_id: 5,
            records: 36,
            kind: ScenarioKind::All(NoncePolicy::Canonical(6)),
            expected: None,
        },
    ]
}

fn policy_at(scenario: &Scenario, index: usize) -> NoncePolicy {
    match scenario.kind {
        ScenarioKind::All(policy) => policy,
        ScenarioKind::Window { start, end, policy } => {
            if (start..end).contains(&index) {
                policy
            } else {
                NoncePolicy::Ordinary
            }
        }
    }
}

fn sub_n(bytes: &mut [u8; 32]) {
    let mut borrow: i16 = 0;
    for i in (0..32).rev() {
        let diff = i16::from(bytes[i]) - i16::from(CURVE_ORDER[i]) - borrow;
        if diff < 0 {
            bytes[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            bytes[i] = diff as u8;
            borrow = 0;
        }
    }
}

fn scalar_reduce(mut bytes: [u8; 32]) -> KScalar {
    if bytes >= CURVE_ORDER {
        sub_n(&mut bytes);
    }
    Option::<KScalar>::from(KScalar::from_repr(bytes.into())).expect("reduced scalar")
}

fn scalar_from_big(x: &BigInt) -> KScalar {
    let (_, raw) = x.to_bytes_be();
    let mut bytes = [0u8; 32];
    bytes[32 - raw.len()..].copy_from_slice(&raw);
    scalar_reduce(bytes)
}

fn point(secp: &Secp256k1<All>, scalar: KScalar) -> PublicKey {
    let bytes = scalar.to_bytes();
    let sk = SecretKey::from_slice(&bytes).expect("nonzero scalar");
    PublicKey::from_secret_key(secp, &sk)
}

fn normalize_point(
    secp: &Secp256k1<All>,
    scalar: KScalar,
    point: PublicKey,
) -> (KScalar, PublicKey) {
    if point.serialize()[0] == 0x03 {
        (-scalar, point.negate(secp))
    } else {
        (scalar, point)
    }
}

fn challenge(rx: &[u8; 32], qx: &[u8; 32], m: &[u8; 32]) -> KScalar {
    let tag = Sha256::digest(b"BIP0340/challenge");
    let mut h = Sha256::new();
    h.update(tag);
    h.update(tag);
    h.update(rx);
    h.update(qx);
    h.update(m);
    scalar_reduce(h.finalize().into())
}

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_be_bytes();
            let start = 8 - chunk.len();
            chunk.copy_from_slice(&v[start..]);
        }
    }
}

fn random_below(rng: &mut Rng, limit: &BigInt) -> BigInt {
    if limit <= &BigInt::one() {
        return BigInt::zero();
    }
    let bits = limit.bits() as usize;
    let bytes = bits.div_ceil(8);
    loop {
        let mut buf = vec![0u8; bytes];
        rng.fill(&mut buf);
        let excess = bytes * 8 - bits;
        if excess > 0 {
            buf[0] &= 0xFFu8 >> excess;
        }
        let x = BigInt::from_bytes_be(Sign::Plus, &buf);
        if &x < limit {
            return x;
        }
    }
}

fn random_nonzero_scalar(rng: &mut Rng) -> KScalar {
    let n = BigInt::from_bytes_be(Sign::Plus, &CURVE_ORDER);
    loop {
        let x = random_below(rng, &n);
        if x.is_zero() {
            continue;
        }
        return scalar_from_big(&x);
    }
}

fn trailing_zeros_be(bytes: &[u8]) -> u32 {
    let mut zeros = 0u32;
    for byte in bytes.iter().rev() {
        if *byte == 0 {
            zeros += 8;
        } else {
            zeros += byte.trailing_zeros();
            break;
        }
    }
    zeros.min(255)
}

fn nonce_zero_bits(k: &KScalar) -> u32 {
    let bytes = k.to_bytes();
    let neg = (-*k).to_bytes();
    trailing_zeros_be(&bytes).max(trailing_zeros_be(&neg))
}

fn sign_with_policy(
    secp: &Secp256k1<All>,
    d: KScalar,
    qx: &[u8; 32],
    sighash: &[u8; 32],
    policy: NoncePolicy,
    rng: &mut Rng,
) -> [u8; 64] {
    let n = BigInt::from_bytes_be(Sign::Plus, &CURVE_ORDER);
    loop {
        let (rx, s) = match policy {
            NoncePolicy::Ordinary => {
                let k_in = random_nonzero_scalar(rng);
                let (k, r) = normalize_point(secp, k_in, point(secp, k_in));
                if nonce_zero_bits(&k) >= 6 {
                    continue;
                }
                let rx = r.x_only_public_key().0.serialize();
                let e = challenge(&rx, qx, sighash);
                (rx, k + e * d)
            }
            NoncePolicy::Canonical(bias_bits) => {
                let max_kp = (&n - BigInt::one()) >> bias_bits;
                let kp = random_below(rng, &(max_kp + BigInt::one()));
                if kp.is_zero() || kp.is_even() {
                    continue;
                }
                let k = scalar_from_big(&(kp << bias_bits));
                let r = point(secp, k);
                if r.serialize()[0] != 0x02 {
                    continue;
                }
                let rx = r.x_only_public_key().0.serialize();
                let e = challenge(&rx, qx, sighash);
                (rx, k + e * d)
            }
            NoncePolicy::Signed(bias_bits) => {
                let max_kp = (&n - BigInt::one()) >> bias_bits;
                let kp = random_below(rng, &(max_kp + BigInt::one()));
                if kp.is_zero() || kp.is_even() {
                    continue;
                }
                let k = scalar_from_big(&(kp << bias_bits));
                let r = point(secp, k);
                // BIP340 uses the even-Y point, so an odd-Y R signs with -k.
                if r.serialize()[0] != 0x03 {
                    continue;
                }
                let rx = r.x_only_public_key().0.serialize();
                let e = challenge(&rx, qx, sighash);
                (rx, -k + e * d)
            }
        };
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&rx);
        sig[32..].copy_from_slice(&s.to_bytes());
        if verify_bip340(&Secp256k1::verification_only(), qx, &sig, sighash) {
            return sig;
        }
    }
}

fn p2tr_script(pubkey: &[u8; 32]) -> ScriptBuf {
    let mut bytes = vec![0x51, 0x20];
    bytes.extend_from_slice(pubkey);
    ScriptBuf::from_bytes(bytes)
}

fn single_input_tx(outpoint: OutPoint, witness: Witness) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness,
        }],
        output: vec![TxOut {
            value: Amount::from_sat(90_000),
            script_pubkey: p2tr_script(&[0x22; 32]),
        }],
    }
}

fn outpoint_for(global_index: usize, key_id: u64) -> OutPoint {
    let mut txid = [0u8; 32];
    txid[..8].copy_from_slice(&(global_index as u64).to_be_bytes());
    txid[8..16].copy_from_slice(&key_id.to_be_bytes());
    txid[0] ^= 0xa5;
    txid[31] = 0x80;
    OutPoint {
        txid: Txid::from_byte_array(txid),
        vout: (global_index % 4) as u32,
    }
}

struct RecordParams {
    d: KScalar,
    qx: [u8; 32],
    policy: NoncePolicy,
    seed: u64,
    key_id: u64,
    height: u32,
    shards: u16,
}

fn make_record(
    secp: &Secp256k1<All>,
    verify_secp: &Secp256k1<secp256k1::VerifyOnly>,
    global_index: usize,
    params: RecordParams,
) -> Result<Record> {
    let RecordParams {
        d,
        qx,
        policy,
        seed,
        key_id,
        height,
        shards,
    } = params;
    let outpoint = outpoint_for(global_index, key_id);
    let prevout = TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: p2tr_script(&qx),
    };
    let unsigned = single_input_tx(outpoint, Witness::new());
    let sighash =
        compute_keypath_sighash(&unsigned, std::slice::from_ref(&prevout), 0, 0x00, None)?;
    let mut rng = Rng(seed ^ 0x9e37_79b9_7f4a_7c15);
    let sig = sign_with_policy(secp, d, &qx, &sighash, policy, &mut rng);
    let tx = single_input_tx(outpoint, Witness::from_slice(&[sig.to_vec()]));
    let block_time = 1_700_000_000i64 + i64::from(height);
    let (records, stats) =
        extract_transaction(verify_secp, &tx, &[prevout], height, block_time, shards)?;
    if records.len() != 1 || stats.records != 1 || stats.invalid_signatures != 0 {
        bail!(
            "expected one valid extracted record, got {} records, stats={stats:?}",
            records.len()
        );
    }
    let record = records[0];
    if record.sighash_e != sighash || record.pubkey != qx || !record.is_keypath {
        bail!("extracted record did not preserve the synthetic signing parameters");
    }
    Ok(record)
}

fn write_shards(out_dir: &Path, records: &[Record], shards: u16) -> Result<()> {
    prepare_out_dir(out_dir)?;
    let run_dir = out_dir.join(RUN_DIR_NAME);
    let writer = RunWriter::new(&run_dir)?;
    let mut chunk = records.to_vec();
    writer.write_chunk(0, &mut chunk)?;
    for shard in 0..shards {
        merge_shard(&run_dir, out_dir, shard)?;
    }
    cleanup_runs(&run_dir)?;
    Ok(())
}

fn expected_json(expected: ExpectedFinding) -> Value {
    json!({
        "bias_bits": expected.bias_bits,
        "m": expected.m,
        "history_signatures": expected.history_signatures,
        "biased_signatures": expected.biased_signatures,
        "stepping_window_index": expected.stepping_window_index,
    })
}

fn main() -> Result<()> {
    let args = Args::parse();
    if args.shards == 0 {
        bail!("--shards must be at least 1");
    }

    let secp = Secp256k1::new();
    let verify_secp = Secp256k1::verification_only();
    let all_scenarios = scenarios();
    let mut records = Vec::new();
    let mut manifest_keys = Vec::new();
    let mut global_index = 0usize;
    let mut height = 800_000u32;

    for scenario in &all_scenarios {
        let d_in = KScalar::from(0x51_0000u64 + scenario.key_id);
        let (d, p) = normalize_point(&secp, d_in, point(&secp, d_in));
        let qx = p.x_only_public_key().0.serialize();
        for index in 0..scenario.records {
            let policy = policy_at(scenario, index);
            let policy_name = match policy {
                NoncePolicy::Ordinary => "ordinary".to_string(),
                NoncePolicy::Canonical(bits) => format!("canonical_b{bits}"),
                NoncePolicy::Signed(bits) => format!("signed_b{bits}"),
            };
            let record = make_record(
                &secp,
                &verify_secp,
                global_index,
                RecordParams {
                    d,
                    qx,
                    policy,
                    seed: ((scenario.key_id << 32) | index as u64) ^ 0x1234_5678_9abc_def0,
                    key_id: scenario.key_id,
                    height,
                    shards: args.shards,
                },
            )
            .with_context(|| {
                format!(
                    "building scenario {} signature {index} ({policy_name})",
                    scenario.name
                )
            })?;
            records.push(record);
            global_index += 1;
            height += 1;
        }
        manifest_keys.push(json!({
            "name": scenario.name,
            "pubkey": hex::encode(qx),
            "privkey": hex::encode(d.to_bytes()),
            "records": scenario.records,
            "expected": scenario.expected.map(expected_json),
        }));
    }

    write_shards(&args.out_dir, &records, args.shards)?;
    let fastcheck = verify_dir(&FastcheckOptions {
        in_dir: args.out_dir.clone(),
        shards: Some(args.shards),
        threads: 0,
        check_meta: true,
    })?;
    if !fastcheck.is_ok() {
        bail!("generated shards failed fastcheck verification");
    }

    let manifest = json!({
        "schema": 1,
        "shards": args.shards,
        "total_records": records.len(),
        "keys": manifest_keys,
    });
    if let Some(parent) = args.manifest.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    fs::write(&args.manifest, serde_json::to_string_pretty(&manifest)?)
        .with_context(|| format!("writing {}", args.manifest.display()))?;

    eprintln!(
        "generated {} records for {} keys in {} shard(s)",
        records.len(),
        all_scenarios.len(),
        args.shards
    );
    eprint!("{}", format_fastcheck_summary(&fastcheck));
    eprintln!("manifest: {}", args.manifest.display());
    eprintln!("parquet:  {}", args.out_dir.display());
    Ok(())
}
