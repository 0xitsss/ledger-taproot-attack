//! End-to-end checks for the `taproot-fastcheck` CLI modes.

use k256::elliptic_curve::PrimeField;
use k256::Scalar as KScalar;
use secp256k1::{All, PublicKey, Secp256k1, SecretKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::process::Command;
use taproot_audit::extract::verify_bip340;
use taproot_audit::model::{shard_for_pubkey, Record};
use taproot_audit::output::{cleanup_runs, merge_shard, prepare_out_dir, RunWriter, RUN_DIR_NAME};

fn point(secp: &Secp256k1<All>, scalar: KScalar) -> PublicKey {
    let sk = SecretKey::from_slice(&scalar.to_bytes()).expect("nonzero scalar");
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
    let bytes: [u8; 32] = h.finalize().into();
    Option::<KScalar>::from(KScalar::from_repr(bytes.into())).expect("canonical challenge")
}

fn signed_record(d_in: KScalar, m: [u8; 32], shards: u16) -> (Record, [u8; 32]) {
    let secp = Secp256k1::new();
    let (d, p) = normalize_point(&secp, d_in, point(&secp, d_in));
    let k_in = Option::<KScalar>::from(KScalar::from_repr(m.into())).expect("canonical nonce");
    let (k, r) = normalize_point(&secp, k_in, point(&secp, k_in));
    let qx = p.x_only_public_key().0.serialize();
    let rx = r.x_only_public_key().0.serialize();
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
        txid: [0x42; 32],
        input_index: 0,
        height: 1,
        block_time: 1_700_000_000,
        is_keypath: true,
        shard: shard_for_pubkey(&qx, shards),
    };
    (record, d.to_bytes().into())
}

fn write_shard(dir: &Path, record: &Record) {
    prepare_out_dir(dir).unwrap();
    let run_dir = dir.join(RUN_DIR_NAME);
    let writer = RunWriter::new(&run_dir).unwrap();
    let mut chunk = vec![*record];
    writer.write_chunk(0, &mut chunk).unwrap();
    merge_shard(&run_dir, dir, record.shard).unwrap();
    cleanup_runs(&run_dir).unwrap();
}

#[test]
fn cli_recovery_and_verification_modes_work() {
    let tmp = tempfile::tempdir().unwrap();
    let shards = 1u16;
    let mut m = [0x40u8; 32];
    m[0] = 7;
    let (record, expected_d) = signed_record(KScalar::from(0x1234u64), m, shards);
    let shard_dir = tmp.path().join("parquet");
    write_shard(&shard_dir, &record);
    let out = tmp.path().join("found.jsonl");

    let bin = env!("CARGO_BIN_EXE_taproot-fastcheck");
    let recovery = Command::new(bin)
        .arg("--in")
        .arg(&shard_dir)
        .arg("--out-jsonl")
        .arg(&out)
        .args(["--small-k-mode", "off", "--threads", "1", "--limit", "1"])
        .output()
        .unwrap();
    assert!(
        recovery.status.success(),
        "recovery failed: {}",
        String::from_utf8_lossy(&recovery.stderr)
    );
    let stdout = String::from_utf8_lossy(&recovery.stdout);
    assert!(stdout.contains("JSONL lines written:"), "{stdout}");
    let line = fs::read_to_string(&out).unwrap();
    let value: Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(value["check_type"], "k=H(m)");
    assert_eq!(value["privkey"].as_str().unwrap(), hex::encode(expected_d));

    let verification = Command::new(bin)
        .arg("--in-dir")
        .arg(&shard_dir)
        .args(["--threads", "1"])
        .output()
        .unwrap();
    assert!(
        verification.status.success(),
        "verification failed: {}",
        String::from_utf8_lossy(&verification.stderr)
    );
    let stdout = String::from_utf8_lossy(&verification.stdout);
    assert!(
        stdout.contains("=== taproot-fastcheck summary ==="),
        "{stdout}"
    );
}
