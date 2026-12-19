//! Synthetic benchmark harness for `taproot-lattice`.
//!
//! Generates deterministic, genuinely valid BIP340 signatures with weak
//! zero-suffix nonces, writes them to Parquet shards through the normal output
//! writer, then measures `run_lattice` on that fixture. Fixture generation is
//! outside the timed region. The output is one JSON object per invocation so
//! `scripts/run_lattice_benchmarks.py` can collect the raw CSV and plots.

use anyhow::{bail, Result};
use clap::Parser;
use k256::elliptic_curve::PrimeField;
use k256::Scalar as KScalar;
use num_bigint::{BigInt, Sign};
use num_traits::{One, Zero};
use secp256k1::{All, PublicKey, Secp256k1, SecretKey};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Instant;
use taproot_audit::lattice::{m_for_bias, run_lattice, LatticeOptions};
use taproot_audit::model::{shard_for_pubkey, Record};
use taproot_audit::output::{cleanup_runs, merge_shard, prepare_out_dir, RunWriter, RUN_DIR_NAME};

const CURVE_ORDER: [u8; 32] = secp256k1::constants::CURVE_ORDER;

#[derive(Parser, Debug)]
#[command(about = "Benchmark taproot-lattice on synthetic weak-nonce signatures")]
struct Args {
    /// Number of distinct public keys (ignored when --key-indices is set).
    #[arg(long, default_value_t = 0)]
    keys: usize,

    /// Explicit key indices to generate, e.g. 75,97, for diagnosing a batch.
    #[arg(long, value_delimiter = ',')]
    key_indices: Vec<usize>,

    /// Weak signatures per key. Must reach the threshold for --bias-bits.
    #[arg(long)]
    records_per_key: usize,

    /// Requested zero-suffix bias.
    #[arg(long, default_value_t = 6)]
    bias_bits: u32,

    /// Worker threads passed to taproot-lattice.
    #[arg(long, default_value_t = 8)]
    threads: usize,

    /// Number of Parquet shards.
    #[arg(long, default_value_t = 8)]
    shards: u16,

    /// Override BKZ block size (default: LatticeOptions::default()).
    #[arg(long)]
    bkz_block_size: Option<usize>,

    /// Override maximum BKZ tours (default: LatticeOptions::default()).
    #[arg(long)]
    bkz_tours: Option<usize>,

    /// Override enumeration node cap (default: LatticeOptions::default()).
    #[arg(long)]
    max_nodes: Option<u64>,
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

fn challenge(rx: &[u8; 32], qx: &[u8; 32], m: &[u8; 32]) -> [u8; 32] {
    let tag = Sha256::digest(b"BIP0340/challenge");
    let mut h = Sha256::new();
    h.update(tag);
    h.update(tag);
    h.update(rx);
    h.update(qx);
    h.update(m);
    let e = scalar_reduce(h.finalize().into());
    e.to_bytes().into()
}

fn message(seed: u64) -> [u8; 32] {
    let mut m = [0x40u8; 32];
    m[0] = (seed & 0xff) as u8;
    m[1] = ((seed & 0xff) as u8).wrapping_mul(3);
    m
}

fn txid(seed: u64, index: u32) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[..8].copy_from_slice(&seed.to_be_bytes());
    t[8..12].copy_from_slice(&index.to_be_bytes());
    t[31] = 0x80 | (seed as u8);
    t
}

#[allow(clippy::too_many_arguments)]
fn weak_record(
    secp: &Secp256k1<All>,
    max_k_prime: &BigInt,
    d: KScalar,
    qx: [u8; 32],
    bias_bits: u32,
    seed: u64,
    txid_seed: u64,
    index: u32,
    shards: u16,
) -> Record {
    let mut rng = Rng(seed ^ 0x9e37_79b9_7f4a_7c15);
    loop {
        let kp = random_below(&mut rng, &(max_k_prime + BigInt::one()));
        if kp.is_zero() {
            continue;
        }
        let k_big = kp << bias_bits;
        let (_, raw) = k_big.to_bytes_be();
        let mut k_bytes = [0u8; 32];
        k_bytes[32 - raw.len()..].copy_from_slice(&raw);
        let k = scalar_reduce(k_bytes);
        let r = point(secp, k);
        if r.serialize()[0] == 0x03 {
            continue;
        }
        let rx = r.x_only_public_key().0.serialize();
        let m = message(seed);
        let e_bytes = challenge(&rx, &qx, &m);
        let e = scalar_reduce(e_bytes);
        let s = k + e * d;
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&rx);
        sig[32..].copy_from_slice(&s.to_bytes());
        let height = 10_000 + index;
        return Record {
            pubkey: qx,
            sig,
            sighash_e: m,
            sighash_type: 0,
            txid: txid(txid_seed, index),
            input_index: 0,
            height,
            block_time: 1_700_000_000 + i64::from(height),
            is_keypath: true,
            shard: shard_for_pubkey(&qx, shards),
        };
    }
}

fn write_shards(dir: &Path, records: &[Record], shards: u16) -> Result<()> {
    prepare_out_dir(dir)?;
    let run_dir = dir.join(RUN_DIR_NAME);
    let writer = RunWriter::new(&run_dir)?;
    let mut chunk = records.to_vec();
    writer.write_chunk(0, &mut chunk)?;
    for shard in 0..shards {
        merge_shard(&run_dir, dir, shard)?;
    }
    cleanup_runs(&run_dir)?;
    Ok(())
}

fn main() -> Result<()> {
    let args = Args::parse();
    let key_ids: Vec<usize> = if args.key_indices.is_empty() {
        (0..args.keys).collect()
    } else {
        args.key_indices.clone()
    };
    if key_ids.is_empty() {
        bail!("--keys or --key-indices must be non-empty");
    }
    let opts_default = LatticeOptions::default();
    let Some(threshold) = m_for_bias(args.bias_bits, opts_default.x_calib) else {
        bail!(
            "--bias-bits {} is not above the default calibration",
            args.bias_bits
        );
    };
    if args.records_per_key < threshold {
        bail!(
            "--records-per-key {} is below m={} for {} bias bits",
            args.records_per_key,
            threshold,
            args.bias_bits
        );
    }

    let secp = Secp256k1::new();
    let order = BigInt::from_bytes_be(Sign::Plus, &CURVE_ORDER);
    let max_k_prime = (&order - BigInt::one()) >> args.bias_bits;
    let mut records = Vec::with_capacity(key_ids.len() * args.records_per_key);
    let mut expected_pubkeys = Vec::with_capacity(key_ids.len());
    for &key in &key_ids {
        let raw_d = KScalar::from(0x10_0000u64 + key as u64);
        let (d, p) = normalize_point(&secp, raw_d, point(&secp, raw_d));
        let qx = p.x_only_public_key().0.serialize();
        expected_pubkeys.push((key, qx));
        let key_seed = key as u64 * 1_000;
        for index in 0..args.records_per_key {
            records.push(weak_record(
                &secp,
                &max_k_prime,
                d,
                qx,
                args.bias_bits,
                key_seed + index as u64,
                key as u64,
                index as u32,
                args.shards,
            ));
        }
    }
    let total_records = records.len();

    let tmp = tempfile::tempdir()?;
    let input = tmp.path().join("parquet");
    write_shards(&input, &records, args.shards)?;

    let out = tmp.path().join("found_lattice.jsonl");
    let mut opts = opts_default;
    opts.input = input;
    opts.out_jsonl = out.clone();
    opts.checkpoint = tmp.path().join("progress.json");
    opts.bias_bits = vec![args.bias_bits];
    opts.stepping = false;
    opts.threads = args.threads;
    if let Some(value) = args.bkz_block_size {
        opts.bkz_block_size = value;
    }
    if let Some(value) = args.bkz_tours {
        opts.bkz_tours = value;
    }
    if let Some(value) = args.max_nodes {
        opts.max_nodes = value;
    }

    let started = Instant::now();
    let summary = run_lattice(&opts)?;
    let wall_seconds = started.elapsed().as_secs_f64();

    let found_pubkeys: std::collections::HashSet<String> = std::fs::read_to_string(&out)?
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter_map(|value| value["pubkey"].as_str().map(str::to_owned))
        .collect();
    let missing_keys: Vec<usize> = expected_pubkeys
        .iter()
        .filter_map(|(key, pubkey)| (!found_pubkeys.contains(&hex::encode(pubkey))).then_some(*key))
        .collect();

    let valid = missing_keys.is_empty() && summary.invalid_records == 0;
    let row = json!({
        "keys": key_ids.len(),
        "records_per_key": args.records_per_key,
        "total_records": total_records,
        "bias_bits": args.bias_bits,
        "m": threshold,
        "threads": args.threads,
        "shards": args.shards,
        "bkz_block_size": opts.bkz_block_size,
        "bkz_tours": opts.bkz_tours,
        "max_nodes": opts.max_nodes,
        "wall_seconds": wall_seconds,
        "summary_seconds": summary.elapsed.as_secs_f64(),
        "keys_per_second": key_ids.len() as f64 / wall_seconds,
        "attacks": summary.attacks,
        "findings": summary.findings,
        "missing_keys": missing_keys,
        "false_positives": summary.false_positives,
        "failed_keys": summary.failed_keys,
        "invalid_records": summary.invalid_records,
        "valid": valid,
    });
    println!("{row}");
    if !valid {
        std::process::exit(1);
    }
    Ok(())
}
