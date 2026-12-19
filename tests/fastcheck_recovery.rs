//! Acceptance tests for the nonce-analysis mode of `taproot-fastcheck`.
//!
//! Synthetic records are genuinely valid BIP340 signatures with deliberately
//! weak nonces. The test-side signing helper is intentionally independent from
//! the production recovery code: it builds signatures from the BIP340
//! equations and verifies them with libsecp256k1.

use k256::elliptic_curve::PrimeField;
use k256::Scalar as KScalar;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use taproot_audit::extract::verify_bip340;
use taproot_audit::model::{shard_for_pubkey, Record};
use taproot_audit::output::{
    cleanup_runs, merge_shard, prepare_out_dir, shard_file_name, RunWriter, RUN_DIR_NAME,
};
use taproot_audit::recovery::{run_recovery, RecoveryOptions, SmallKMode};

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

fn msg(seed: u8) -> [u8; 32] {
    let mut m = [0x40u8; 32];
    m[0] = seed;
    m
}

fn txid(seed: u8, idx: u8) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[0] = seed;
    t[1] = idx;
    t[31] = seed.wrapping_add(0x80);
    t
}

/// Build a valid BIP340 signature with chosen secret `d_in` and nonce `k_in`.
/// Both are normalized to the even-Y representatives, as BIP340 signing does.
fn signed_record(
    d_in: KScalar,
    k_in: KScalar,
    m: [u8; 32],
    height: u32,
    txid: [u8; 32],
    input_index: u32,
    shards: u16,
) -> (Record, KScalar) {
    let secp = Secp256k1::new();
    let (d, p) = normalize_point(&secp, d_in, point(&secp, d_in));
    let (k, r) = normalize_point(&secp, k_in, point(&secp, k_in));
    let qx = p.x_only_public_key().0.serialize();
    let rx = r.x_only_public_key().0.serialize();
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
    (record, d)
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

fn base_options(input: PathBuf, out_jsonl: PathBuf) -> RecoveryOptions {
    RecoveryOptions {
        input,
        out_jsonl,
        threads: 2,
        limit: None,
        small_k_bits: 1,
        small_k_mode: SmallKMode::Off,
        verify_signatures: true,
        include_pubkey_nonce: true,
        edge_sort_chunk: 1_000_000,
    }
}

fn read_jsonl(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn hex32(bytes: &[u8; 32]) -> String {
    hex::encode(bytes)
}

fn hex64(bytes: &[u8; 64]) -> String {
    hex::encode(bytes)
}

#[test]
fn finds_nonce_equal_message_for_ten_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let shards = 4u16;
    let mut records = Vec::new();
    let mut expected = Vec::new();
    for key in 0..10u64 {
        let d = KScalar::from(0x1000 + key);
        let (normalized_d, _) = {
            let secp = Secp256k1::new();
            let p = point(&secp, d);
            normalize_point(&secp, d, p)
        };
        expected.push(normalized_d.to_bytes().to_vec());
        for j in 0..10u8 {
            let m = msg((key as u8 + 1) * 10 + j);
            let k = scalar_reduce(m);
            let (record, _) = signed_record(
                d,
                k,
                m,
                100 + u32::from(j),
                txid(key as u8, j),
                u32::from(j % 2),
                shards,
            );
            records.push(record);
        }
    }
    let out_dir = tmp.path().join("parquet");
    write_shards(&out_dir, &records, shards);
    let out = tmp.path().join("found.jsonl");
    let opts = base_options(out_dir, out.clone());
    let summary = run_recovery(&opts).unwrap();

    let lines = read_jsonl(&out);
    assert_eq!(lines.len(), 10, "one line per recovered key");
    assert_eq!(summary.findings_by_type.get("k=H(m)").copied(), Some(10));
    for line in &lines {
        assert_eq!(line["source"], "single_check");
        assert_eq!(line["check_type"], "k=H(m)");
        assert_eq!(line["verified"], true);
        assert!(line["privkey"].is_string());
        assert!(line["cycle_length"].is_null());
        let pk = line["pubkey"].as_str().unwrap();
        assert!(expected.iter().any(|d| {
            let bytes: [u8; 32] = d.as_slice().try_into().unwrap();
            let secp = Secp256k1::new();
            let p = point(&secp, scalar_reduce(bytes));
            p.x_only_public_key().0.serialize() == hex::decode(pk).unwrap().as_slice()
        }));
    }
}

#[test]
fn finds_same_key_nonce_reuse_as_two_edge_cycle() {
    let tmp = tempfile::tempdir().unwrap();
    let shards = 1u16;
    let d = KScalar::from(0x2222u64);
    let k = KScalar::from(0x3333u64);
    let (r1, expected_d) = signed_record(d, k, msg(1), 1, txid(1, 0), 0, shards);
    let (r2, _) = signed_record(d, k, msg(2), 2, txid(1, 1), 1, shards);
    assert_eq!(r1.sig[..32], r2.sig[..32], "same nonce point");
    let out_dir = tmp.path().join("parquet");
    write_shards(&out_dir, &[r1, r2], shards);
    let out = tmp.path().join("found.jsonl");
    let summary = run_recovery(&base_options(out_dir, out.clone())).unwrap();

    let lines = read_jsonl(&out);
    assert_eq!(lines.len(), 1);
    assert_eq!(
        summary.findings_by_type.get("cycle_reuse").copied(),
        Some(1)
    );
    assert_eq!(lines[0]["source"], "cycle_reuse");
    assert_eq!(lines[0]["check_type"], "cycle_reuse");
    assert_eq!(lines[0]["cycle_length"], 2);
    assert_eq!(lines[0]["verified"], true);
    assert_eq!(
        lines[0]["privkey"].as_str().unwrap(),
        hex::encode(expected_d.to_bytes())
    );
}

#[test]
fn finds_two_keys_with_two_shared_nonces() {
    let tmp = tempfile::tempdir().unwrap();
    let shards = 1u16;
    let d1 = KScalar::from(0x4444u64);
    let d2 = KScalar::from(0x5555u64);
    let k1 = KScalar::from(0x6666u64);
    let k2 = KScalar::from(0x7777u64);
    let mut records = Vec::new();
    let mut expected = Vec::new();
    for (i, (d, k, m)) in [
        (d1, k1, msg(11)),
        (d1, k2, msg(12)),
        (d2, k1, msg(21)),
        (d2, k2, msg(22)),
    ]
    .into_iter()
    .enumerate()
    {
        let (r, normalized_d) =
            signed_record(d, k, m, 10 + i as u32, txid(9, i as u8), i as u32, shards);
        records.push(r);
        expected.push(hex::encode(normalized_d.to_bytes()));
    }
    let out_dir = tmp.path().join("parquet");
    write_shards(&out_dir, &records, shards);
    let out = tmp.path().join("found.jsonl");
    let summary = run_recovery(&base_options(out_dir, out.clone())).unwrap();

    let lines = read_jsonl(&out);
    assert_eq!(lines.len(), 2);
    assert_eq!(
        summary.findings_by_type.get("cycle_reuse").copied(),
        Some(2)
    );
    for line in &lines {
        assert_eq!(line["cycle_length"], 4);
        let pk = line["privkey"].as_str().unwrap();
        assert!(expected.iter().any(|e| e == pk));
    }
}

#[test]
fn one_shared_nonce_across_two_keys_is_underdetermined() {
    let tmp = tempfile::tempdir().unwrap();
    let shards = 1u16;
    let d1 = KScalar::from(0x8888u64);
    let d2 = KScalar::from(0x9999u64);
    let k = KScalar::from(0xaaaau64);
    let (r1, _) = signed_record(d1, k, msg(31), 1, txid(3, 0), 0, shards);
    let (r2, _) = signed_record(d2, k, msg(32), 2, txid(3, 1), 1, shards);
    let out_dir = tmp.path().join("parquet");
    write_shards(&out_dir, &[r1, r2], shards);
    let out = tmp.path().join("found.jsonl");
    let summary = run_recovery(&base_options(out_dir, out.clone())).unwrap();

    assert!(read_jsonl(&out).is_empty());
    assert_eq!(summary.findings_by_type.get("cycle_reuse").copied(), None);
    assert!(summary.underdetermined_components >= 1);
}

#[test]
fn solves_key_attached_to_a_recovered_cycle() {
    // Q1 reuses one nonce twice (2-cycle). Q2 also used that nonce once, but
    // has no cycle of its own. Solving Q1's cycle reveals k, and the path
    // R -> Q2 then reveals d2.
    let tmp = tempfile::tempdir().unwrap();
    let shards = 1u16;
    let d1 = KScalar::from(0xab01u64);
    let d2 = KScalar::from(0xcd02u64);
    let k = KScalar::from(0xef03u64);
    let (r1, expected_d1) = signed_record(d1, k, msg(33), 1, txid(3, 2), 0, shards);
    let (r2, _) = signed_record(d1, k, msg(34), 2, txid(3, 3), 1, shards);
    let (r3, expected_d2) = signed_record(d2, k, msg(35), 3, txid(3, 4), 0, shards);
    let out_dir = tmp.path().join("parquet");
    write_shards(&out_dir, &[r1, r2, r3], shards);
    let out = tmp.path().join("found.jsonl");
    let summary = run_recovery(&base_options(out_dir, out.clone())).unwrap();

    let lines = read_jsonl(&out);
    assert_eq!(lines.len(), 2);
    assert_eq!(
        summary.findings_by_type.get("cycle_reuse").copied(),
        Some(2)
    );
    let expected = [
        hex::encode(expected_d1.to_bytes()),
        hex::encode(expected_d2.to_bytes()),
    ];
    for line in &lines {
        assert_eq!(line["cycle_length"], 2);
        let pk = line["privkey"].as_str().unwrap();
        assert!(expected.iter().any(|e| e == pk));
    }
}

#[test]
fn finds_k_equal_d_and_emits_recovered_d() {
    let tmp = tempfile::tempdir().unwrap();
    let shards = 1u16;
    let d = KScalar::from(0xbcdefu64);
    let (record, expected_d) = signed_record(d, d, msg(41), 1, txid(4, 0), 0, shards);
    assert_eq!(record.sig[..32], record.pubkey, "R must equal Q");
    let out_dir = tmp.path().join("parquet");
    write_shards(&out_dir, &[record], shards);
    let out = tmp.path().join("found.jsonl");
    let summary = run_recovery(&base_options(out_dir, out.clone())).unwrap();

    let lines = read_jsonl(&out);
    assert_eq!(lines.len(), 1);
    assert_eq!(
        summary.findings_by_type.get("k=d_suspect").copied(),
        Some(1)
    );
    assert_eq!(lines[0]["source"], "k=d_suspect");
    assert_eq!(lines[0]["check_type"], "k=d_suspect");
    assert_eq!(lines[0]["verified"], true);
    assert_eq!(
        lines[0]["privkey"].as_str().unwrap(),
        hex::encode(expected_d.to_bytes())
    );
}

#[test]
fn finds_nonce_from_public_key_coordinates() {
    let tmp = tempfile::tempdir().unwrap();
    let shards = 1u16;
    let secp = Secp256k1::new();
    let d = KScalar::from(0x1234u64);
    let p = point(&secp, d);
    // BIP340 public keys are the even-Y representative of the point.
    let (_, p_even) = normalize_point(&secp, d, p);
    let qx: [u8; 32] = p_even.x_only_public_key().0.serialize();
    let qy: [u8; 32] = p_even.serialize_uncompressed()[33..65].try_into().unwrap();

    let (rx, _) = signed_record(d, scalar_reduce(qx), msg(51), 1, txid(5, 0), 0, shards);
    let (ry, _) = signed_record(d, scalar_reduce(qy), msg(52), 2, txid(5, 1), 1, shards);
    let out_dir = tmp.path().join("parquet");
    write_shards(&out_dir, &[rx, ry], shards);
    let out = tmp.path().join("found.jsonl");
    let summary = run_recovery(&base_options(out_dir, out.clone())).unwrap();

    let lines = read_jsonl(&out);
    assert_eq!(lines.len(), 2);
    assert_eq!(summary.findings_by_type.get("k=Q_x").copied(), Some(1));
    assert_eq!(summary.findings_by_type.get("k=Q_y").copied(), Some(1));
    for line in &lines {
        assert_eq!(line["source"], "single_check");
        assert!(line["verified"].as_bool().unwrap());
        assert!(line["privkey"].is_string());
    }
}

#[test]
fn finds_small_k_with_bsgs_and_bloom() {
    for (mode, bits) in [(SmallKMode::Bsgs, 20u32), (SmallKMode::Bloom, 16u32)] {
        let tmp = tempfile::tempdir().unwrap();
        let shards = 1u16;
        let d = KScalar::from(0x13579u64);
        let k = KScalar::from(12345u64);
        let (record, expected_d) = signed_record(d, k, msg(61), 1, txid(6, 0), 0, shards);
        let out_dir = tmp.path().join("parquet");
        write_shards(&out_dir, &[record], shards);
        let out = tmp.path().join("found.jsonl");
        let mut opts = base_options(out_dir, out.clone());
        opts.small_k_bits = bits;
        opts.small_k_mode = mode;
        let summary = run_recovery(&opts).unwrap();

        let lines = read_jsonl(&out);
        assert_eq!(lines.len(), 1, "mode {mode:?}");
        assert_eq!(summary.findings_by_type.get("small_k").copied(), Some(1));
        assert_eq!(lines[0]["check_type"], "small_k");
        assert_eq!(lines[0]["source"], "single_check");
        assert_eq!(
            lines[0]["privkey"].as_str().unwrap(),
            hex::encode(expected_d.to_bytes())
        );
    }
}

#[test]
fn jsonl_uses_documented_schema_and_appends() {
    let tmp = tempfile::tempdir().unwrap();
    let shards = 1u16;
    let d = KScalar::from(0x2468u64);
    let m = msg(71);
    let k = scalar_reduce(m);
    let mut t = [0u8; 32];
    t[0] = 0x01;
    t[31] = 0x02;
    let (record, _) = signed_record(d, k, m, 42, t, 3, shards);
    let out_dir = tmp.path().join("parquet");
    write_shards(&out_dir, &[record], shards);
    let out = tmp.path().join("found.jsonl");
    fs::write(&out, "{\"preexisting\":true}\n").unwrap();
    let summary = run_recovery(&base_options(out_dir, out.clone())).unwrap();
    assert_eq!(summary.findings_by_type.get("k=H(m)").copied(), Some(1));

    let text = fs::read_to_string(&out).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "append, do not truncate");
    let line: Value = serde_json::from_str(lines[1]).unwrap();
    for field in [
        "pubkey",
        "privkey",
        "source",
        "check_type",
        "height",
        "txid",
        "input_index",
        "sig",
        "sighash_e",
        "sighash_type",
        "cycle_length",
        "verified",
        "shard",
        "found_at_utc",
        "tool_version",
    ] {
        assert!(line.get(field).is_some(), "missing field {field}");
    }
    assert_eq!(line["pubkey"].as_str().unwrap().len(), 64);
    assert_eq!(line["privkey"].as_str().unwrap().len(), 64);
    assert_eq!(line["sig"].as_str().unwrap().len(), 128);
    assert_eq!(line["sighash_e"].as_str().unwrap().len(), 64);
    assert_eq!(line["sighash_e"], hex32(&m));
    assert_eq!(line["verified"], true);
    assert_eq!(line["height"], 42);
    assert_eq!(line["input_index"], 3);
    assert_eq!(line["sighash_type"], 0);
    assert_eq!(line["tool_version"], env!("CARGO_PKG_VERSION"));
    assert!(line["found_at_utc"].as_str().unwrap().ends_with('Z'));
    // Txid is stored little-endian internally; JSONL uses display order.
    let tx = line["txid"].as_str().unwrap();
    assert_eq!(&tx[..2], "02");
    assert_eq!(&tx[62..], "01");
}

#[test]
fn missing_input_does_not_create_output() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("found.jsonl");
    let opts = base_options(tmp.path().join("missing"), out.clone());
    assert!(run_recovery(&opts).is_err());
    assert!(!out.exists());
}

#[test]
fn limit_and_single_file_input_work() {
    let tmp = tempfile::tempdir().unwrap();
    let shards = 2u16;
    let mut records = Vec::new();
    for key in 0..5u64 {
        let d = KScalar::from(0x3000 + key);
        let m = msg(80 + key as u8);
        let k = scalar_reduce(m);
        let (record, _) = signed_record(d, k, m, 1 + key as u32, txid(8, key as u8), 0, shards);
        records.push(record);
    }
    let out_dir = tmp.path().join("parquet");
    write_shards(&out_dir, &records, shards);
    let out = tmp.path().join("found.jsonl");
    let mut opts = base_options(out_dir.clone(), out.clone());
    opts.limit = Some(2);
    let summary = run_recovery(&opts).unwrap();
    assert_eq!(summary.analyzed, 2);

    let single = out_dir.join(shard_file_name(records[0].shard));
    let out2 = tmp.path().join("found2.jsonl");
    let mut opts2 = base_options(single, out2.clone());
    opts2.limit = Some(1);
    let summary2 = run_recovery(&opts2).unwrap();
    assert_eq!(summary2.analyzed, 1);
    assert_eq!(read_jsonl(&out2).len(), 1);
}

#[test]
fn ignores_non_keypath_and_invalid_signatures() {
    let tmp = tempfile::tempdir().unwrap();
    let shards = 1u16;
    let d = KScalar::from(0x5555u64);
    let m = msg(91);
    let (good, _) = signed_record(d, scalar_reduce(m), m, 1, txid(9, 0), 0, shards);
    let mut script_path = good;
    script_path.is_keypath = false;
    script_path.txid = txid(9, 1);
    let mut bad = good;
    bad.sig[40] ^= 0x01;
    bad.txid = txid(9, 2);
    let out_dir = tmp.path().join("parquet");
    write_shards(&out_dir, &[good, script_path, bad], shards);
    let out = tmp.path().join("found.jsonl");
    let summary = run_recovery(&base_options(out_dir, out.clone())).unwrap();
    assert_eq!(summary.keypath_records, 2);
    assert_eq!(summary.invalid_signatures, 1);
    assert_eq!(summary.analyzed, 1);
    assert_eq!(read_jsonl(&out).len(), 1);
}

#[test]
fn finds_four_cycle_across_external_sort_runs() {
    // Force multiple external-sort runs with a tiny chunk size.
    let tmp = tempfile::tempdir().unwrap();
    let shards = 2u16;
    let d1 = KScalar::from(0x11111u64);
    let d2 = KScalar::from(0x22222u64);
    let k1 = KScalar::from(0x33333u64);
    let k2 = KScalar::from(0x44444u64);
    let mut records = Vec::new();
    for (i, (d, k, m)) in [
        (d1, k1, msg(101)),
        (d1, k2, msg(102)),
        (d2, k1, msg(103)),
        (d2, k2, msg(104)),
    ]
    .into_iter()
    .enumerate()
    {
        let (r, _) = signed_record(d, k, m, 20 + i as u32, txid(11, i as u8), i as u32, shards);
        records.push(r);
    }
    let out_dir = tmp.path().join("parquet");
    write_shards(&out_dir, &records, shards);
    let out = tmp.path().join("found.jsonl");
    let mut opts = base_options(out_dir, out.clone());
    opts.edge_sort_chunk = 1; // test-only knob
    let summary = run_recovery(&opts).unwrap();
    assert_eq!(
        summary.findings_by_type.get("cycle_reuse").copied(),
        Some(2)
    );
    assert_eq!(read_jsonl(&out).len(), 2);
}

#[test]
fn output_matches_expected_nonce_math_for_one_record() {
    // A direct sanity check of the JSONL fields against the record.
    let tmp = tempfile::tempdir().unwrap();
    let shards = 1u16;
    let d = KScalar::from(0x7777u64);
    let m = msg(111);
    let (record, _) = signed_record(d, scalar_reduce(m), m, 700_000, txid(12, 0), 4, shards);
    let out_dir = tmp.path().join("parquet");
    write_shards(&out_dir, &[record], shards);
    let out = tmp.path().join("found.jsonl");
    run_recovery(&base_options(out_dir, out.clone())).unwrap();
    let line = &read_jsonl(&out)[0];
    assert_eq!(line["pubkey"], hex32(&record.pubkey));
    assert_eq!(line["sig"], hex64(&record.sig));
    assert_eq!(line["height"], 700_000);
    assert_eq!(line["input_index"], 4);
    assert_eq!(line["shard"], u64::from(record.shard));
    assert_eq!(line["sighash_e"], hex32(&record.sighash_e));
}
