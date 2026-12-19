use secp256k1::{Keypair, Message, Secp256k1};
use std::fs;
use std::path::Path;
use std::process::Command;
use taproot_audit::model::{shard_for_pubkey, Record};
use taproot_audit::output::{cleanup_runs, merge_shard, prepare_out_dir, RunWriter, RUN_DIR_NAME};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_taproot-lattice")
}

fn write_key_shard(dir: &Path, count: u32) {
    prepare_out_dir(dir).unwrap();
    let secp = Secp256k1::new();
    let keypair = Keypair::from_seckey_slice(&secp, &[7u8; 32]).unwrap();
    let pubkey = keypair.x_only_public_key().0.serialize();
    let shard = shard_for_pubkey(&pubkey, 1);
    let records: Vec<Record> = (0..count)
        .map(|i| {
            let sighash_e = [i as u8 + 1; 32];
            let sig = secp
                .sign_schnorr_no_aux_rand(&Message::from_digest(sighash_e), &keypair)
                .serialize();
            Record {
                pubkey,
                sig,
                sighash_e,
                sighash_type: 0,
                txid: [i as u8; 32],
                input_index: 0,
                height: 1_000 + i,
                block_time: 1_700_000_000 + i64::from(i),
                is_keypath: true,
                shard,
            }
        })
        .collect();
    let run_dir = dir.join(RUN_DIR_NAME);
    let writer = RunWriter::new(&run_dir).unwrap();
    let mut chunk = records;
    writer.write_chunk(0, &mut chunk).unwrap();
    merge_shard(&run_dir, dir, shard).unwrap();
    cleanup_runs(&run_dir).unwrap();
}

fn write_short_key_shard(dir: &Path) {
    write_key_shard(dir, 36);
}

#[test]
fn help_lists_the_required_options() {
    let out = Command::new(bin()).arg("--help").output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    for flag in [
        "--in",
        "--out-jsonl",
        "--bias-bits",
        "--bias-suffix",
        "--bkz-block-size",
        "--stepping",
        "--threads",
        "--checkpoint",
        "--resume",
        "--x-calib",
        "--log-level",
    ] {
        assert!(text.contains(flag), "missing {flag} in --help");
    }
}

#[test]
fn accepts_explicit_boolean_and_comma_separated_bias_values() {
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(bin())
        .args([
            "--in",
            tmp.path().join("does-not-exist").to_str().unwrap(),
            "--out-jsonl",
            tmp.path().join("out.jsonl").to_str().unwrap(),
            "--stepping",
            "false",
            "--bias-bits",
            "6,7,8",
            "--threads",
            "1",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("invalid value"),
        "clap rejected a valid value: {stderr}"
    );
    // The input is intentionally missing. The command should reach the input
    // validation layer rather than fail while parsing arguments.
    assert!(
        stderr.contains("error") && stderr.contains("input"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn accepts_explicit_comma_separated_common_suffix_patterns() {
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(bin())
        .args([
            "--in",
            tmp.path().join("does-not-exist").to_str().unwrap(),
            "--out-jsonl",
            tmp.path().join("out.jsonl").to_str().unwrap(),
            "--bias-suffix",
            "000001,0011",
            "--threads",
            "1",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("invalid value") && !stderr.contains("unexpected argument"),
        "clap rejected a valid common-suffix value: {stderr}"
    );
    assert!(
        stderr.contains("error") && stderr.contains("input"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn debug_logging_shows_plan_key_and_lattice_details() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("parquet");
    write_key_shard(&input, 37);
    let out = tmp.path().join("found_lattice.jsonl");
    let checkpoint = tmp.path().join("progress.json");
    let result = Command::new(bin())
        .args([
            "--in",
            input.to_str().unwrap(),
            "--out-jsonl",
            out.to_str().unwrap(),
            "--checkpoint",
            checkpoint.to_str().unwrap(),
            "--bias-bits",
            "8",
            "--bias-suffix",
            "000000",
            "--stepping",
            "false",
            "--threads",
            "1",
            "--bkz-block-size",
            "2",
            "--bkz-tours",
            "1",
            "--max-nodes",
            "1",
            "--log-level",
            "debug",
        ])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "binary failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let stderr = String::from_utf8_lossy(&result.stderr);
    for needle in [
        "lattice plan:",
        "attack-start",
        "window attack",
        "lattice init: dim=38",
        "BKZ tour",
        "attack-done",
    ] {
        assert!(
            stderr.contains(needle),
            "missing debug log {needle:?} in stderr:\n{stderr}"
        );
    }
}

#[test]
fn binary_completes_a_short_key_shard_and_writes_a_checkpoint() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("parquet");
    write_short_key_shard(&input);
    let out = tmp.path().join("found_lattice.jsonl");
    let checkpoint = tmp.path().join("progress.json");
    let result = Command::new(bin())
        .args([
            "--in",
            input.to_str().unwrap(),
            "--out-jsonl",
            out.to_str().unwrap(),
            "--checkpoint",
            checkpoint.to_str().unwrap(),
            "--bias-bits",
            "6",
            "--stepping",
            "false",
            "--threads",
            "1",
        ])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "binary failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(stdout.contains("short keys skipped"));
    assert!(stdout.contains("keys processed"));
    assert_eq!(fs::read_to_string(&out).unwrap(), "");
    let checkpoint: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&checkpoint).unwrap()).unwrap();
    assert_eq!(checkpoint["keys_processed"], 1);
    assert_eq!(checkpoint["skipped_short"], 1);
    assert_eq!(checkpoint["findings"], 0);
}
