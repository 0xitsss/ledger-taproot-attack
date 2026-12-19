//! End-to-end acceptance tests for `taproot-lattice`.
//!
//! Synthetic signatures are genuinely valid BIP340 signatures with deliberately
//! weak nonces. The signing helper normalizes the secret and nonce to even-Y
//! representatives exactly as BIP340 does, and only accepts a weak nonce when
//! `2^b * k'` already has an even-Y point (so the effective nonce still has the
//! zero suffix).

use k256::elliptic_curve::PrimeField;
use k256::Scalar as KScalar;
use num_bigint::{BigInt, Sign};
use num_traits::{One, Zero};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use taproot_audit::extract::verify_bip340;
use taproot_audit::lattice::{run_lattice, LatticeOptions};
use taproot_audit::model::{shard_for_pubkey, Record};
use taproot_audit::output::{cleanup_runs, merge_shard, prepare_out_dir, RunWriter, RUN_DIR_NAME};

use secp256k1::{All, PublicKey, Secp256k1, SecretKey};

const CURVE_ORDER: [u8; 32] = secp256k1::constants::CURVE_ORDER;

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
        x.wrapping_mul(0x2545F4914F6CDD1D)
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
        let mut bytes = [0u8; 32];
        let (_, raw) = x.to_bytes_be();
        bytes[32 - raw.len()..].copy_from_slice(&raw);
        return scalar_reduce(bytes);
    }
}

fn msg(seed: u8) -> [u8; 32] {
    let mut m = [0x40u8; 32];
    m[0] = seed;
    m[1] = seed.wrapping_mul(3);
    m
}

fn txid(seed: u64, idx: u32) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[..8].copy_from_slice(&seed.to_be_bytes());
    t[8..12].copy_from_slice(&idx.to_be_bytes());
    t[31] = 0x80 | (seed as u8);
    t
}

/// Build one valid BIP340 signature with a chosen (normalized) secret and a
/// nonce that has `bias_bits` trailing zero bits while its point has even Y.
fn weak_signed_record(
    d_in: KScalar,
    bias_bits: u32,
    seed: u64,
    height: u32,
    txid: [u8; 32],
    input_index: u32,
    shards: u16,
) -> (Record, KScalar) {
    let secp = Secp256k1::new();
    let (d, p) = normalize_point(&secp, d_in, point(&secp, d_in));
    let qx = p.x_only_public_key().0.serialize();
    let n = BigInt::from_bytes_be(Sign::Plus, &CURVE_ORDER);
    let max_kp = (&n - BigInt::one()) >> bias_bits;
    let mut rng = Rng(seed ^ 0x9e37_79b9_7f4a_7c15);
    loop {
        let kp = random_below(&mut rng, &(max_kp.clone() + BigInt::one()));
        if kp.is_zero() {
            continue;
        }
        let k_big = kp << bias_bits;
        let (_, raw) = k_big.to_bytes_be();
        let mut k_bytes = [0u8; 32];
        k_bytes[32 - raw.len()..].copy_from_slice(&raw);
        let k = scalar_reduce(k_bytes);
        let r = point(&secp, k);
        // BIP340 uses R with even Y. If the weak k has odd Y, signing would
        // replace it with n-k, which is not a zero-suffix nonce, so reject it.
        if r.serialize()[0] == 0x03 {
            continue;
        }
        let rx = r.x_only_public_key().0.serialize();
        let m = msg((seed & 0xff) as u8);
        let e = challenge(&rx, &qx, &m);
        let s = k + e * d;
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&rx);
        sig[32..].copy_from_slice(&s.to_bytes());
        assert!(
            verify_bip340(&Secp256k1::verification_only(), &qx, &sig, &m),
            "test helper must produce a valid signature"
        );
        let record = Record {
            pubkey: qx,
            sig,
            sighash_e: m,
            sighash_type: 0,
            txid,
            input_index,
            height,
            block_time: 1_700_000_000 + i64::from(height),
            is_keypath: true,
            shard: shard_for_pubkey(&qx, shards),
        };
        return (record, d);
    }
}

/// Build one valid BIP340 signature whose effective signing nonce satisfies
/// `k = 2^bias_bits * k' + suffix_value` and whose nonce point has even Y.
#[allow(clippy::too_many_arguments)]
fn weak_common_suffix_record(
    d_in: KScalar,
    bias_bits: u32,
    suffix_value: u64,
    seed: u64,
    height: u32,
    txid: [u8; 32],
    input_index: u32,
    shards: u16,
) -> (Record, KScalar) {
    let secp = Secp256k1::new();
    let (d, p) = normalize_point(&secp, d_in, point(&secp, d_in));
    let qx = p.x_only_public_key().0.serialize();
    let n = BigInt::from_bytes_be(Sign::Plus, &CURVE_ORDER);
    let suffix = BigInt::from(suffix_value);
    assert!(suffix < (BigInt::one() << bias_bits));
    let max_kp = (&n - &suffix - BigInt::one()) >> bias_bits;
    let mut rng = Rng(seed ^ 0x6a09_e667_f3bc_c909);
    loop {
        let kp = random_below(&mut rng, &(max_kp.clone() + BigInt::one()));
        if kp.is_zero() {
            continue;
        }
        let k_big = (kp << bias_bits) + &suffix;
        let (_, raw) = k_big.to_bytes_be();
        let mut k_bytes = [0u8; 32];
        k_bytes[32 - raw.len()..].copy_from_slice(&raw);
        let k = scalar_reduce(k_bytes);
        let r = point(&secp, k);
        if r.serialize()[0] == 0x03 {
            continue;
        }
        let rx = r.x_only_public_key().0.serialize();
        let m = msg((seed & 0xff) as u8);
        let e = challenge(&rx, &qx, &m);
        let s = k + e * d;
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&rx);
        sig[32..].copy_from_slice(&s.to_bytes());
        assert!(verify_bip340(
            &Secp256k1::verification_only(),
            &qx,
            &sig,
            &m
        ));
        let record = Record {
            pubkey: qx,
            sig,
            sighash_e: m,
            sighash_type: 0,
            txid,
            input_index,
            height,
            block_time: 1_700_000_000 + i64::from(height),
            is_keypath: true,
            shard: shard_for_pubkey(&qx, shards),
        };
        return (record, d);
    }
}

/// Build a valid signature with an ordinary (non-weak) nonce.
fn ordinary_record(
    d_in: KScalar,
    seed: u64,
    height: u32,
    txid: [u8; 32],
    input_index: u32,
    shards: u16,
) -> Record {
    let secp = Secp256k1::new();
    let (d, p) = normalize_point(&secp, d_in, point(&secp, d_in));
    let qx = p.x_only_public_key().0.serialize();
    let mut rng = Rng(seed ^ 0xd1b5_4a32_d192_ed03);
    let k_in = random_nonzero_scalar(&mut rng);
    let (k, r) = normalize_point(&secp, k_in, point(&secp, k_in));
    let rx = r.x_only_public_key().0.serialize();
    let m = msg((seed & 0xff) as u8);
    let e = challenge(&rx, &qx, &m);
    let s = k + e * d;
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&rx);
    sig[32..].copy_from_slice(&s.to_bytes());
    assert!(verify_bip340(
        &Secp256k1::verification_only(),
        &qx,
        &sig,
        &m
    ));
    Record {
        pubkey: qx,
        sig,
        sighash_e: m,
        sighash_type: 0,
        txid,
        input_index,
        height,
        block_time: 1_700_000_000 + i64::from(height),
        is_keypath: true,
        shard: shard_for_pubkey(&qx, shards),
    }
}

fn write_shards(dir: &Path, records: &[Record], shards: u16) {
    prepare_out_dir(dir).unwrap();
    let run_dir = dir.join(RUN_DIR_NAME);
    let writer = RunWriter::new(&run_dir).unwrap();
    let mut chunk = records.to_vec();
    writer.write_chunk(0, &mut chunk).unwrap();
    for shard in 0..shards {
        merge_shard(&run_dir, dir, shard).unwrap();
    }
    cleanup_runs(&run_dir).unwrap();
}

fn base_options(input: PathBuf, out_jsonl: PathBuf) -> LatticeOptions {
    LatticeOptions {
        input,
        out_jsonl,
        bias_bits: vec![6],
        stepping: false,
        threads: 2,
        checkpoint: PathBuf::from("progress.json"),
        ..LatticeOptions::default()
    }
}

fn read_jsonl(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn normalized_secret(d: KScalar) -> (KScalar, [u8; 32]) {
    let secp = Secp256k1::new();
    let (normalized, p) = normalize_point(&secp, d, point(&secp, d));
    (normalized, p.x_only_public_key().0.serialize())
}

#[test]
fn short_keys_are_skipped_before_any_lattice_attack() {
    let tmp = tempfile::tempdir().unwrap();
    let shards = 1u16;
    let d = KScalar::from(0x3333_4444u64);
    let mut records = Vec::new();
    for i in 0..36u32 {
        records.push(ordinary_record(
            d,
            30_000 + u64::from(i),
            3_000 + i,
            txid(19, i),
            0,
            shards,
        ));
    }
    let input = tmp.path().join("parquet");
    write_shards(&input, &records, shards);
    let out = tmp.path().join("found_lattice.jsonl");
    let mut opts = base_options(input, out.clone());
    opts.checkpoint = tmp.path().join("progress.json");
    let summary = run_lattice(&opts).unwrap();
    assert_eq!(summary.keys_processed, 1);
    assert_eq!(summary.skipped_short, 1);
    assert_eq!(summary.keys_attacked, 0);
    assert_eq!(summary.attacks, 0);
    assert_eq!(summary.findings, 0);
    assert!(read_jsonl(&out).is_empty());
}

#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "the 256-bit BKZ acceptance is only practical in release mode"
)]
fn recovers_a_zero_suffix_key_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let shards = 2u16;
    let d = KScalar::from(0x1234_5678u64);
    let (normalized_d, pubkey) = normalized_secret(d);
    let mut records = Vec::new();
    for i in 0..52u32 {
        let (record, _) = weak_signed_record(
            d,
            6,
            10_000 + u64::from(i),
            500 + i,
            txid(7, i),
            i % 3,
            shards,
        );
        records.push(record);
    }
    assert!(records.iter().all(|r| r.pubkey == pubkey));

    let input = tmp.path().join("parquet");
    write_shards(&input, &records, shards);
    let out = tmp.path().join("found_lattice.jsonl");
    let mut opts = base_options(input, out.clone());
    opts.checkpoint = tmp.path().join("progress.json");
    opts.stepping = false;
    let summary = run_lattice(&opts).unwrap();
    assert_eq!(summary.findings, 1);
    assert_eq!(summary.keys_processed, 1);
    assert_eq!(summary.skipped_short, 0);
    assert_eq!(summary.attacks, 1);

    let lines = read_jsonl(&out);
    assert_eq!(lines.len(), 1);
    let line = &lines[0];
    assert_eq!(line["pubkey"], hex::encode(pubkey));
    assert_eq!(line["privkey"], hex::encode(normalized_d.to_bytes()));
    assert_eq!(line["bias_bits"], 6);
    assert_eq!(line["bias_type"], "zero_suffix");
    assert_eq!(line["bias_suffix"], "000000");
    assert_eq!(line["m"], 52);
    assert_eq!(line["history_signatures"], 52);
    assert_eq!(line["biased_signatures"], 52);
    assert_eq!(line["stepping_window_index"], 0);
    assert_eq!(line["height_start"], 500);
    assert_eq!(line["height_end"], 551);
    assert_eq!(line["sighash_type"], 0);
    assert_eq!(line["verified"], true);
    assert_eq!(line["tool_version"], "0.1.0");
    assert_eq!(line["shard"], records[0].shard);
    assert!(line["txid_start"].as_str().unwrap().len() == 64);
    assert!(line["txid_end"].as_str().unwrap().len() == 64);
    assert!(line["found_at_utc"].as_str().unwrap().ends_with('Z'));

    let checkpoint: Value =
        serde_json::from_str(&fs::read_to_string(&opts.checkpoint).unwrap()).unwrap();
    assert_eq!(checkpoint["keys_processed"], 1);
    assert_eq!(checkpoint["findings"], 1);
    assert_eq!(
        checkpoint["last_pubkey"].as_str().unwrap(),
        hex::encode(pubkey)
    );
}

#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "the 256-bit BKZ acceptance is only practical in release mode"
)]
fn recovers_a_common_suffix_000001_key_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let shards = 2u16;
    let d = KScalar::from(0x8765_4321u64);
    let (normalized_d, pubkey) = normalized_secret(d);
    let mut records = Vec::new();
    for i in 0..52u32 {
        let (record, _) = weak_common_suffix_record(
            d,
            6,
            1,
            60_000 + u64::from(i),
            6_000 + i,
            txid(27, i),
            i % 2,
            shards,
        );
        assert_eq!(record.pubkey, pubkey);
        records.push(record);
    }

    let input = tmp.path().join("parquet");
    write_shards(&input, &records, shards);
    let out = tmp.path().join("found_lattice.jsonl");
    let mut opts = base_options(input, out.clone());
    opts.bias_bits = vec![6];
    opts.stepping = false;
    opts.checkpoint = tmp.path().join("progress.json");
    let summary = run_lattice(&opts).unwrap();
    assert_eq!(summary.findings, 1);
    assert_eq!(summary.keys_processed, 1);
    assert_eq!(summary.skipped_short, 0);

    let lines = read_jsonl(&out);
    assert_eq!(lines.len(), 1);
    let line = &lines[0];
    assert_eq!(line["pubkey"], hex::encode(pubkey));
    assert_eq!(line["privkey"], hex::encode(normalized_d.to_bytes()));
    assert_eq!(line["bias_bits"], 6);
    assert_eq!(line["bias_type"], "common_suffix");
    assert_eq!(line["bias_suffix"], "000001");
    assert_eq!(line["m"], 52);
    assert_eq!(line["history_signatures"], 52);
    assert_eq!(line["biased_signatures"], 52);
    assert_eq!(line["verified"], true);
}

#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "the 256-bit BKZ acceptance is only practical in release mode"
)]
fn resume_skips_processed_keys_appends_and_repairs_a_truncated_tail() {
    let tmp = tempfile::tempdir().unwrap();
    let shards = 2u16;
    let mut records = Vec::new();
    for key in 0..2u64 {
        let d = KScalar::from(0x2000_0000 + key);
        for i in 0..52u32 {
            let (record, _) = weak_signed_record(
                d,
                6,
                key * 1000 + u64::from(i),
                2_000 + i,
                txid(17, i),
                0,
                shards,
            );
            records.push(record);
        }
    }
    let input = tmp.path().join("parquet");
    write_shards(&input, &records, shards);

    let out = tmp.path().join("found_lattice.jsonl");
    let mut opts = base_options(input, out.clone());
    opts.checkpoint = tmp.path().join("progress.json");
    let initial = run_lattice(&opts).unwrap();
    assert_eq!(initial.findings, 2);

    let original = fs::read_to_string(&out).unwrap();
    let original_lines: Vec<&str> = original.lines().collect();
    assert_eq!(original_lines.len(), 2);
    let first_line: Value = serde_json::from_str(original_lines[0]).unwrap();
    let first_pubkey = first_line["pubkey"].as_str().unwrap().to_string();
    let first_shard = first_line["shard"].as_u64().unwrap();

    // Rewind the checkpoint to the first key and leave a truncated third line,
    // as if the process died while appending the second finding.
    fs::write(&out, format!("{}\n{{\"pubkey\":\"dead", original_lines[0])).unwrap();
    let mut checkpoint: Value =
        serde_json::from_str(&fs::read_to_string(&opts.checkpoint).unwrap()).unwrap();
    checkpoint["last_pubkey"] = Value::String(first_pubkey.clone());
    checkpoint["shard"] = Value::from(first_shard);
    checkpoint["keys_processed"] = Value::from(1);
    checkpoint["keys_attacked"] = Value::from(1);
    checkpoint["findings"] = Value::from(1);
    checkpoint["false_positives"] = Value::from(0);
    checkpoint["attacks"] = Value::from(1);
    checkpoint["failed_keys"] = Value::from(0);
    checkpoint["skipped_short"] = Value::from(0);
    checkpoint["skipped_resume"] = Value::from(0);
    fs::write(
        &opts.checkpoint,
        serde_json::to_vec_pretty(&checkpoint).unwrap(),
    )
    .unwrap();

    opts.resume = true;
    let resumed = run_lattice(&opts).unwrap();
    assert_eq!(resumed.skipped_resume, 1);
    assert_eq!(resumed.keys_processed, 2);
    assert_eq!(resumed.findings, 2);

    let lines = read_jsonl(&out);
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["pubkey"], first_pubkey);
    assert!(lines.iter().all(|line| line["verified"] == true));
    let pubkeys: Vec<&str> = lines
        .iter()
        .map(|line| line["pubkey"].as_str().unwrap())
        .collect();
    assert_ne!(pubkeys[0], pubkeys[1]);
    assert!(pubkeys.iter().all(|key| key.len() == 64));
}

#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "the 256-bit BKZ acceptance is only practical in release mode"
)]
fn direct_parquet_rows_with_invalid_signatures_are_not_analyzed() {
    let tmp = tempfile::tempdir().unwrap();
    let shards = 1u16;
    let d = KScalar::from(0x4444_5555u64);
    let mut records = Vec::new();
    for i in 0..52u32 {
        records.push(
            weak_signed_record(
                d,
                6,
                40_000 + u64::from(i),
                4_000 + i,
                txid(21, i),
                0,
                shards,
            )
            .0,
        );
    }
    let mut forged = records[0];
    forged.sig[0] ^= 0x01;
    records.push(forged);

    let input = tmp.path().join("parquet");
    write_shards(&input, &records, shards);
    let out = tmp.path().join("found_lattice.jsonl");
    let mut opts = base_options(input, out.clone());
    opts.stepping = false;
    let summary = run_lattice(&opts).unwrap();
    assert_eq!(summary.invalid_records, 1);
    assert_eq!(summary.findings, 1);
}

#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "the 256-bit BKZ acceptance is only practical in release mode"
)]
fn the_same_pubkey_is_pooled_across_shard_files() {
    let tmp = tempfile::tempdir().unwrap();
    let shards = 2u16;
    let d = KScalar::from(0x6666_7777u64);
    let mut records = Vec::new();
    for i in 0..52u32 {
        let mut record = weak_signed_record(
            d,
            6,
            50_000 + u64::from(i),
            5_000 + i,
            txid(23, i),
            0,
            shards,
        )
        .0;
        record.shard = if i < 26 { 0 } else { 1 };
        records.push(record);
    }

    let input = tmp.path().join("parquet");
    write_shards(&input, &records, shards);
    let out = tmp.path().join("found_lattice.jsonl");
    let mut opts = base_options(input, out.clone());
    opts.stepping = false;
    let summary = run_lattice(&opts).unwrap();
    assert_eq!(summary.findings, 1);
}

#[test]
#[ignore = "runs dozens of full BKZ attacks; execute explicitly for the stepping acceptance"]
fn stepping_finds_an_interior_biased_run_and_non_stepping_misses_it() {
    let tmp = tempfile::tempdir().unwrap();
    let shards = 4u16;
    let d = KScalar::from(0x2222_3333u64);
    let (_, pubkey) = normalized_secret(d);
    let mut records = Vec::new();
    for i in 0..200u32 {
        let seed = 20_000 + u64::from(i);
        let record = if (74..111).contains(&i) {
            weak_signed_record(d, 8, seed, 1_000 + i, txid(11, i), 0, shards).0
        } else {
            ordinary_record(d, seed, 1_000 + i, txid(11, i), 0, shards)
        };
        assert_eq!(record.pubkey, pubkey);
        records.push(record);
    }
    let input = tmp.path().join("parquet");
    write_shards(&input, &records, shards);

    let out_no = tmp.path().join("no_stepping.jsonl");
    let mut opts = base_options(input.clone(), out_no.clone());
    opts.bias_bits = vec![8];
    opts.stepping = false;
    opts.checkpoint = tmp.path().join("no_stepping.progress.json");
    let summary = run_lattice(&opts).unwrap();
    assert_eq!(summary.findings, 0);
    assert!(read_jsonl(&out_no).is_empty());

    let out_yes = tmp.path().join("stepping.jsonl");
    opts.out_jsonl = out_yes.clone();
    opts.stepping = true;
    // The compatibility field is deliberately set below the number of
    // disjoint windows; Section III-E does not cap the window list.
    opts.max_windows = 1;
    opts.checkpoint = tmp.path().join("stepping.progress.json");
    let summary = run_lattice(&opts).unwrap();
    assert_eq!(summary.findings, 1);
    let lines = read_jsonl(&out_yes);
    assert_eq!(lines.len(), 1);
    let window = lines[0]["stepping_window_index"].as_u64().unwrap();
    assert_eq!(window, 74, "expected the disjoint block [74, 111)");
    assert_eq!(lines[0]["m"], 37);
    assert_eq!(lines[0]["bias_bits"], 8);
    assert_eq!(lines[0]["verified"], true);
}

#[test]
#[ignore = "100-key acceptance run takes minutes; execute explicitly"]
fn recovers_one_hundred_zero_suffix_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let shards = 8u16;
    let mut records = Vec::new();
    let mut expected = Vec::new();
    for key in 0..100u64 {
        let d = KScalar::from(0x10_0000 + key);
        let (normalized_d, pubkey) = normalized_secret(d);
        expected.push((pubkey, normalized_d.to_bytes()));
        for i in 0..52u32 {
            let (record, _) = weak_signed_record(
                d,
                6,
                key * 1000 + u64::from(i),
                10_000 + i,
                txid(key, i),
                0,
                shards,
            );
            assert_eq!(record.pubkey, pubkey);
            records.push(record);
        }
    }
    let input = tmp.path().join("parquet");
    write_shards(&input, &records, shards);
    let out = tmp.path().join("found_lattice.jsonl");
    let mut opts = base_options(input, out.clone());
    opts.bias_bits = vec![6];
    opts.stepping = false;
    opts.threads = 8;
    opts.checkpoint = tmp.path().join("progress.json");
    let summary = run_lattice(&opts).unwrap();
    assert_eq!(summary.findings, 100);
    assert_eq!(summary.keys_processed, 100);
    let lines = read_jsonl(&out);
    assert_eq!(lines.len(), 100);
    for (pubkey, privkey) in expected {
        let found = lines
            .iter()
            .find(|line| line["pubkey"] == hex::encode(pubkey))
            .expect("key must be recovered");
        assert_eq!(found["privkey"], hex::encode(privkey));
        assert_eq!(found["verified"], true);
    }
}
