//! Offline `--blk-dir` scan tests using a synthetic, genuinely mined regtest
//! chain written in Bitcoin Core `blk*.dat` framing.

use bitcoin::absolute::LockTime;
use bitcoin::blockdata::block::{Block, Header, Version as BlockVersion};
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::pow::CompactTarget;
use bitcoin::secp256k1::{All, Keypair, Message, Secp256k1};
use bitcoin::transaction::Version as TxVersion;
use bitcoin::{Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::path::Path;

use arrow::array::{
    BooleanArray, FixedSizeBinaryArray, Int64Array, UInt16Array, UInt32Array, UInt8Array,
};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use taproot_audit::blkdir::scan_blk_dir;
use taproot_audit::extract::compute_keypath_sighash;
use taproot_audit::model::Record;
use taproot_audit::output::{meta_file_name, shard_file_name};
use taproot_audit::scan::ScanConfig;
use taproot_audit::verify::{verify_dir, FastcheckOptions};

const REGTEST_BITS: u32 = 0x207f_ffff;

// ---------------------------------------------------------------------------
// Chain construction helpers
// ---------------------------------------------------------------------------

fn p2tr_script(pubkey: &[u8; 32]) -> ScriptBuf {
    let mut bytes = vec![0x51, 0x20];
    bytes.extend_from_slice(pubkey);
    ScriptBuf::from_bytes(bytes)
}

fn p2tr_out(sats: u64, pubkey: &[u8; 32]) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: p2tr_script(pubkey),
    }
}

fn coinbase_tx(tag: u8, outputs: Vec<TxOut>) -> Transaction {
    Transaction {
        version: TxVersion::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(vec![0x01, tag]),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: outputs,
    }
}

fn spend_tx(previous_output: OutPoint, outputs: Vec<TxOut>) -> Transaction {
    Transaction {
        version: TxVersion::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: outputs,
    }
}

fn sign_keypath(
    secp: &Secp256k1<All>,
    tx: &mut Transaction,
    prevouts: &[TxOut],
    input_index: usize,
    keypair: &Keypair,
    sighash_type: u8,
    annex: Option<&[u8]>,
) {
    let sighash = compute_keypath_sighash(tx, prevouts, input_index, sighash_type, annex)
        .expect("key-path sighash");
    let sig = secp
        .sign_schnorr_no_aux_rand(&Message::from_digest(sighash), keypair)
        .serialize();
    let mut sig_bytes = sig.to_vec();
    if sighash_type != 0x00 {
        sig_bytes.push(sighash_type);
    }
    let mut elements = vec![sig_bytes];
    if let Some(annex) = annex {
        elements.push(annex.to_vec());
    }
    tx.input[input_index].witness = Witness::from_slice(&elements);
}

fn mine_block(prev: &Block, txs: Vec<Transaction>) -> Block {
    let mut block = Block {
        header: Header {
            version: BlockVersion::TWO,
            prev_blockhash: prev.block_hash(),
            merkle_root: bitcoin::TxMerkleNode::all_zeros(),
            time: prev.header.time + 1,
            bits: CompactTarget::from_consensus(REGTEST_BITS),
            nonce: 0,
        },
        txdata: txs,
    };
    block.header.merkle_root = block.compute_merkle_root().expect("merkle root");
    let mut nonce = 0u32;
    loop {
        block.header.nonce = nonce;
        let hash = block.header.block_hash();
        if block.header.target().is_met_by(hash) {
            return block;
        }
        nonce = nonce.checked_add(1).expect("regtest nonce overflow");
    }
}

struct Fixture {
    genesis: Block,
    block1: Block,
    block2a: Block,
    block3a: Block,
    block2b: Block,
    tx1: Transaction,
    tx2: Transaction,
    tx3: Transaction,
    tx4: Transaction,
    tx5: Transaction,
    tx6: Transaction,
    tx_orphan: Transaction,
    pk1: [u8; 32],
    pk2: [u8; 32],
    pk3: [u8; 32],
    sighash_tx3: [u8; 32],
}

fn build_fixture() -> Fixture {
    let secp = Secp256k1::new();
    let kp1 = Keypair::from_seckey_slice(&secp, &[1u8; 32]).unwrap();
    let kp2 = Keypair::from_seckey_slice(&secp, &[2u8; 32]).unwrap();
    let kp3 = Keypair::from_seckey_slice(&secp, &[3u8; 32]).unwrap();
    let pk1 = kp1.x_only_public_key().0.serialize();
    let pk2 = kp2.x_only_public_key().0.serialize();
    let pk3 = kp3.x_only_public_key().0.serialize();

    let genesis = genesis_block(Network::Regtest);

    // Height 1: coinbase funding output 0 (P2TR pk1) and output 1 (P2TR pk2).
    let cb1 = coinbase_tx(
        1,
        vec![
            p2tr_out(100_000, &pk1),
            p2tr_out(50_000, &pk2),
            // Provably unspendable output; should not be retained in the UTXO index.
            TxOut {
                value: Amount::from_sat(0),
                script_pubkey: ScriptBuf::from_bytes(vec![0x6a, 0x01, 0x00]),
            },
        ],
    );
    let block1 = mine_block(&genesis, vec![cb1.clone()]);

    // Height 2a: tx1 spends height-1 output 0 (pk1, 64-byte default sighash).
    let prev_tx1 = vec![p2tr_out(100_000, &pk1)];
    let mut tx1 = spend_tx(
        OutPoint {
            txid: cb1.compute_txid(),
            vout: 0,
        },
        vec![p2tr_out(90_000, &pk3)],
    );
    sign_keypath(&secp, &mut tx1, &prev_tx1, 0, &kp1, 0x00, None);

    let cb2 = coinbase_tx(
        2,
        vec![
            p2tr_out(70_000, &pk1), // vout 0: second pk1 spend at height 3
            p2tr_out(60_000, &pk2), // vout 1: invalid-signature spend at height 3
            p2tr_out(30_000, &pk1), // vout 2: script-path spend at height 3
        ],
    );
    let block2a = mine_block(&block1, vec![cb2.clone(), tx1.clone()]);

    // Height 2b orphan: competes with block2a but has no child, so less work.
    let cb2b = coinbase_tx(22, vec![p2tr_out(40_000, &pk3)]);
    let prev_orphan = vec![p2tr_out(100_000, &pk1)];
    let mut tx_orphan = spend_tx(
        OutPoint {
            txid: cb1.compute_txid(),
            vout: 0,
        },
        vec![p2tr_out(80_000, &pk2)],
    );
    sign_keypath(&secp, &mut tx_orphan, &prev_orphan, 0, &kp1, 0x00, None);
    let block2b = mine_block(&block1, vec![cb2b, tx_orphan.clone()]);

    // Height 3a: extends block2a.
    let cb3 = coinbase_tx(3, vec![p2tr_out(45_000, &pk3)]);

    // tx2: pk2, 65-byte SIGHASH_ALL signature.
    let prev_tx2 = vec![p2tr_out(50_000, &pk2)];
    let mut tx2 = spend_tx(
        OutPoint {
            txid: cb1.compute_txid(),
            vout: 1,
        },
        vec![p2tr_out(40_000, &pk3)],
    );
    sign_keypath(&secp, &mut tx2, &prev_tx2, 0, &kp2, 0x01, None);

    // tx3: pk3, key-path spend with annex `[sig, annex]`.
    let annex3 = vec![0x50, 0xaa, 0xbb, 0xcc];
    let prev_tx3 = vec![p2tr_out(90_000, &pk3)];
    let mut tx3 = spend_tx(
        OutPoint {
            txid: tx1.compute_txid(),
            vout: 0,
        },
        vec![p2tr_out(80_000, &pk1)],
    );
    let sighash_tx3 =
        compute_keypath_sighash(&tx3, &prev_tx3, 0, 0x00, Some(&annex3)).expect("annex sighash");
    sign_keypath(&secp, &mut tx3, &prev_tx3, 0, &kp3, 0x00, Some(&annex3));

    // tx4: second pk1 signature, this time SIGHASH_NONE (65-byte).
    let prev_tx4 = vec![p2tr_out(70_000, &pk1)];
    let mut tx4 = spend_tx(
        OutPoint {
            txid: cb2.compute_txid(),
            vout: 0,
        },
        vec![p2tr_out(60_000, &pk2)],
    );
    sign_keypath(&secp, &mut tx4, &prev_tx4, 0, &kp1, 0x02, None);

    // tx5: tampered BIP340 signature -> logged and excluded.
    let prev_tx5 = vec![p2tr_out(60_000, &pk2)];
    let mut tx5 = spend_tx(
        OutPoint {
            txid: cb2.compute_txid(),
            vout: 1,
        },
        vec![p2tr_out(50_000, &pk1)],
    );
    sign_keypath(&secp, &mut tx5, &prev_tx5, 0, &kp2, 0x00, None);
    {
        let mut elements = tx5.input[0].witness.to_vec();
        elements[0][10] ^= 0x01;
        tx5.input[0].witness = Witness::from_slice(&elements);
    }

    // tx6: script-path witness (two non-annex elements) -> skipped.
    let mut tx6 = spend_tx(
        OutPoint {
            txid: cb2.compute_txid(),
            vout: 2,
        },
        vec![p2tr_out(20_000, &pk2)],
    );
    tx6.input[0].witness = Witness::from_slice(&[vec![0x11; 64], vec![0x51, 0x20, 0x01]]);

    let block3a = mine_block(
        &block2a,
        vec![
            cb3,
            tx2.clone(),
            tx3.clone(),
            tx4.clone(),
            tx5.clone(),
            tx6.clone(),
        ],
    );

    Fixture {
        genesis,
        block1,
        block2a,
        block3a,
        block2b,
        tx1,
        tx2,
        tx3,
        tx4,
        tx5,
        tx6,
        tx_orphan,
        pk1,
        pk2,
        pk3,
        sighash_tx3,
    }
}

fn blk_record(block: &Block) -> Vec<u8> {
    let raw = serialize(block);
    let mut out = Vec::with_capacity(8 + raw.len());
    out.extend_from_slice(&Network::Regtest.magic().to_bytes());
    out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    out.extend_from_slice(&raw);
    out
}

fn write_blocks_file(dir: &Path, name: &str, blocks: &[&Block], zero_pad: usize) {
    let mut bytes = Vec::new();
    for block in blocks {
        bytes.extend_from_slice(&blk_record(block));
    }
    bytes.extend(std::iter::repeat_n(0u8, zero_pad));
    fs::write(dir.join(name), bytes).unwrap();
}

/// Standard multi-file layout: genesis/h1/h2a/orphan in file 0 (plus padding),
/// the main-chain tip h3a in file 1 (plus padding), and an all-zero file 2.
fn write_standard_blocks(fx: &Fixture, dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    write_blocks_file(
        dir,
        "blk00000.dat",
        &[&fx.genesis, &fx.block1, &fx.block2a, &fx.block2b],
        512,
    );
    write_blocks_file(dir, "blk00001.dat", &[&fx.block3a], 128);
    write_blocks_file(dir, "blk00002.dat", &[], 64);
}

fn test_config(out_dir: &Path, start: u32, end: u32, shards: u16) -> ScanConfig {
    ScanConfig {
        start_height: start,
        end_height: end,
        shards,
        out_dir: out_dir.to_path_buf(),
        chunk_blocks: 1, // force one run file per processed block
        threads: 2,
    }
}

// ---------------------------------------------------------------------------
// Parquet reading helpers
// ---------------------------------------------------------------------------

fn read_shard(path: &Path) -> Vec<Record> {
    let file = File::open(path).unwrap_or_else(|e| panic!("open {}: {e}", path.display()));
    let reader = ParquetRecordBatchReaderBuilder::try_new(file)
        .unwrap()
        .with_batch_size(3)
        .build()
        .unwrap();
    let mut out = Vec::new();
    for batch in reader {
        let batch = batch.unwrap();
        let pubkey = batch
            .column(0)
            .as_any()
            .downcast_ref::<FixedSizeBinaryArray>()
            .unwrap();
        let sig = batch
            .column(1)
            .as_any()
            .downcast_ref::<FixedSizeBinaryArray>()
            .unwrap();
        let sighash_e = batch
            .column(2)
            .as_any()
            .downcast_ref::<FixedSizeBinaryArray>()
            .unwrap();
        let sighash_type = batch
            .column(3)
            .as_any()
            .downcast_ref::<UInt8Array>()
            .unwrap();
        let txid = batch
            .column(4)
            .as_any()
            .downcast_ref::<FixedSizeBinaryArray>()
            .unwrap();
        let input_index = batch
            .column(5)
            .as_any()
            .downcast_ref::<UInt32Array>()
            .unwrap();
        let height = batch
            .column(6)
            .as_any()
            .downcast_ref::<UInt32Array>()
            .unwrap();
        let block_time = batch
            .column(7)
            .as_any()
            .downcast_ref::<Int64Array>()
            .unwrap();
        let is_keypath = batch
            .column(8)
            .as_any()
            .downcast_ref::<BooleanArray>()
            .unwrap();
        let shard = batch
            .column(9)
            .as_any()
            .downcast_ref::<UInt16Array>()
            .unwrap();
        for i in 0..batch.num_rows() {
            out.push(Record {
                pubkey: pubkey.value(i).try_into().unwrap(),
                sig: sig.value(i).try_into().unwrap(),
                sighash_e: sighash_e.value(i).try_into().unwrap(),
                sighash_type: sighash_type.value(i),
                txid: txid.value(i).try_into().unwrap(),
                input_index: input_index.value(i),
                height: height.value(i),
                block_time: block_time.value(i),
                is_keypath: is_keypath.value(i),
                shard: shard.value(i),
            });
        }
    }
    out
}

fn collect_all_records(out_dir: &Path, shards: u16) -> Vec<Record> {
    let mut all = Vec::new();
    for shard in 0..shards {
        let records = read_shard(&out_dir.join(shard_file_name(shard)));
        assert!(records
            .windows(2)
            .all(|pair| pair[0].sort_key() <= pair[1].sort_key()));
        for r in &records {
            assert_eq!(r.shard, shard);
            let hash = sha256::Hash::hash(&r.pubkey).to_byte_array();
            let prefix = u64::from_be_bytes(hash[..8].try_into().unwrap());
            assert_eq!(prefix % u64::from(shards), u64::from(shard));
        }
        all.extend(records);
    }
    all
}

#[test]
fn xor_blk_files_produce_the_same_shards() {
    let fx = build_fixture();
    let tmp = tempfile::tempdir().unwrap();
    let blocks_dir = tmp.path().join("blocks");
    write_standard_blocks(&fx, &blocks_dir);
    let utxo_db = tmp.path().join("utxo-index.redb");
    let plain_out = tmp.path().join("plain");
    scan_blk_dir(
        &blocks_dir,
        &utxo_db,
        false,
        test_config(&plain_out, 2, 3, 4),
        false,
    )
    .unwrap();

    let key = [0x03, 0x11, 0x4f, 0x00, 0x80, 0xe7, 0x33, 0xa2];
    fs::write(blocks_dir.join("xor.dat"), key).unwrap();
    for (name, padding) in [("blk00000.dat", 512), ("blk00001.dat", 128)] {
        let path = blocks_dir.join(name);
        let mut bytes = fs::read(&path).unwrap();
        let payload_len = bytes.len() - padding;
        // Core writes the records through XOR and may leave preallocated space zeroed.
        for (byte, key_byte) in bytes[..payload_len].iter_mut().zip(key.iter().cycle()) {
            *byte ^= key_byte;
        }
        fs::write(path, bytes).unwrap();
    }

    let xor_out = tmp.path().join("xor");
    let summary = scan_blk_dir(
        &blocks_dir,
        &utxo_db,
        false,
        test_config(&xor_out, 2, 3, 4),
        false,
    )
    .unwrap();
    assert_eq!(summary.total_records, 4);
    assert_eq!(
        collect_all_records(&xor_out, 4),
        collect_all_records(&plain_out, 4)
    );
    for shard in 0..4 {
        assert_eq!(
            fs::read(xor_out.join(meta_file_name(shard))).unwrap(),
            fs::read(plain_out.join(meta_file_name(shard))).unwrap()
        );
    }
    let fastcheck = std::process::Command::new(env!("CARGO_BIN_EXE_taproot-fastcheck"))
        .arg("--in-dir")
        .arg(&xor_out)
        .args(["--shards", "4", "--threads", "2"])
        .output()
        .unwrap();
    assert!(
        fastcheck.status.success(),
        "{}",
        String::from_utf8_lossy(&fastcheck.stderr)
    );
    let stdout = String::from_utf8(fastcheck.stdout).unwrap();
    assert!(stdout.contains("valid signatures: 4 (all BIP340 checks passed)"));
    assert!(stdout.contains("verdict:          OK"));

    fs::write(blocks_dir.join("xor.dat"), [0; 7]).unwrap();
    let err = scan_blk_dir(
        &blocks_dir,
        &utxo_db,
        false,
        test_config(&xor_out, 2, 3, 4),
        false,
    )
    .unwrap_err();
    assert!(err.to_string().contains("expected an 8-byte block XOR key"));
}

fn assert_fastcheck_ok(out_dir: &Path, shards: u16) {
    let summary = verify_dir(&FastcheckOptions {
        in_dir: out_dir.to_path_buf(),
        shards: Some(shards),
        threads: 2,
        check_meta: true,
    })
    .expect("fastcheck runs");
    assert!(
        summary.is_ok(),
        "fastcheck failed: {}",
        taproot_audit::verify::format_fastcheck_summary(&summary)
    );
    assert_eq!(summary.total_records(), summary.total_valid());
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn blk_dir_scan_regtest_end_to_end() {
    let fx = build_fixture();
    let tmp = tempfile::tempdir().unwrap();
    let blocks_dir = tmp.path().join("blocks");
    write_standard_blocks(&fx, &blocks_dir);

    let out_dir = tmp.path().join("parquet");
    let utxo_db = tmp.path().join("utxo-index.redb");
    // A stale/garbage database at the target path must be recreated.
    fs::write(&utxo_db, b"not a redb database").unwrap();

    let cfg = test_config(&out_dir, 2, 3, 4);
    let summary =
        scan_blk_dir(&blocks_dir, &utxo_db, false, cfg, false).expect("blk-dir scan succeeds");

    assert_eq!(summary.start_height, 2);
    assert_eq!(summary.end_height, 3);
    assert_eq!(summary.blocks_scanned, 2);
    assert_eq!(summary.total_records, 4);
    assert_eq!(summary.unique_pubkeys, 3);
    assert_eq!(summary.height_min, Some(2));
    assert_eq!(summary.height_max, Some(3));
    assert_eq!(summary.max_signatures_per_key, 2);
    assert_eq!(summary.stats.txs, 6);
    assert_eq!(summary.stats.inputs, 6);
    assert_eq!(summary.stats.p2tr_inputs, 6);
    assert_eq!(summary.stats.records, 4);
    assert_eq!(summary.stats.script_path, 1);
    assert_eq!(summary.stats.invalid_signatures, 1);
    assert_eq!(summary.stats.malformed, 0);
    assert_eq!(summary.stats.rejected(), 1);

    // UTXO database is removed after a successful run unless kept; temp runs too.
    assert!(!utxo_db.exists());
    assert!(!out_dir.join(".runs").exists());

    // All shard files and metadata exist, even empty ones.
    for shard in 0..4u16 {
        assert!(out_dir.join(shard_file_name(shard)).exists());
        assert!(out_dir.join(meta_file_name(shard)).exists());
        let meta: serde_json::Value =
            serde_json::from_slice(&fs::read(out_dir.join(meta_file_name(shard))).unwrap())
                .unwrap();
        assert_eq!(meta["shard"], shard);
    }

    // Aggregate histogram across shards: two keys with 1 sig, one key with 2.
    let mut hist: BTreeMap<u64, u64> = BTreeMap::new();
    for meta in &summary.shard_metas {
        for (n, count) in &meta.signatures_per_key_histogram {
            *hist.entry(*n).or_insert(0) += count;
        }
    }
    assert_eq!(hist, BTreeMap::from([(1u64, 2u64), (2, 1)]));

    assert_fastcheck_ok(&out_dir, 4);

    let records = collect_all_records(&out_dir, 4);
    assert_eq!(records.len(), 4);
    let txid = |tx: &Transaction| tx.compute_txid().to_byte_array();
    let txids: HashSet<[u8; 32]> = records.iter().map(|r| r.txid).collect();
    for forbidden in [&fx.tx5, &fx.tx6, &fx.tx_orphan] {
        assert!(!txids.contains(&txid(forbidden)));
    }

    let time2 = i64::from(fx.block2a.header.time);
    let time3 = i64::from(fx.block3a.header.time);
    let expected = [
        (fx.pk1, 2u32, txid(&fx.tx1), 0x00u8, time2, None),
        (fx.pk2, 3, txid(&fx.tx2), 0x01, time3, None),
        (fx.pk3, 3, txid(&fx.tx3), 0x00, time3, Some(fx.sighash_tx3)),
        (fx.pk1, 3, txid(&fx.tx4), 0x02, time3, None),
    ];
    for (pk, height, txid, sighash_type, time, sighash_e) in expected {
        let matches: Vec<&Record> = records
            .iter()
            .filter(|r| {
                r.pubkey == pk && r.height == height && r.txid == txid && r.input_index == 0
            })
            .collect();
        assert_eq!(
            matches.len(),
            1,
            "expected one record for height {height} txid {txid:?}"
        );
        let r = matches[0];
        assert_eq!(r.sighash_type, sighash_type);
        assert_eq!(r.block_time, time);
        assert!(r.is_keypath, "annex-bearing key-path spend stays key-path");
        if let Some(e) = sighash_e {
            assert_eq!(r.sighash_e, e, "annex must be committed in sighash");
        }
    }

    // The annex spend record uses the annex-aware sighash (sanity check against
    // a different annex-free computation).
    let annex_free =
        compute_keypath_sighash(&fx.tx3, &[p2tr_out(90_000, &fx.pk3)], 0, 0x00, None).unwrap();
    assert_ne!(fx.sighash_tx3, annex_free);
}

#[test]
fn blk_dir_partial_chain_requires_allow_partial() {
    let fx = build_fixture();
    let tmp = tempfile::tempdir().unwrap();
    let blocks_dir = tmp.path().join("blocks");
    fs::create_dir_all(&blocks_dir).unwrap();
    // Chain only reaches height 2 (block3a omitted).
    write_blocks_file(
        &blocks_dir,
        "blk00000.dat",
        &[&fx.genesis, &fx.block1, &fx.block2a],
        0,
    );

    let out_dir = tmp.path().join("parquet");
    let utxo_db = tmp.path().join("utxo.redb");
    let cfg = test_config(&out_dir, 1, 3, 3);
    let err = scan_blk_dir(&blocks_dir, &utxo_db, false, cfg.clone(), false)
        .expect_err("tip 2 is below requested end 3");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("tip") && msg.contains("3") && msg.contains("2"),
        "unexpected error: {msg}"
    );

    let summary =
        scan_blk_dir(&blocks_dir, &utxo_db, false, cfg, true).expect("partial scan allowed");
    assert_eq!(summary.start_height, 1);
    assert_eq!(summary.end_height, 2);
    assert_eq!(summary.blocks_scanned, 2);
    assert_eq!(summary.total_records, 1);
    assert_eq!(summary.stats.txs, 1);
    assert_eq!(summary.stats.records, 1);
    assert_fastcheck_ok(&out_dir, 3);
    assert!(!utxo_db.exists());

    // Even with allow_partial, a start above the tip is an error.
    let out_dir2 = tmp.path().join("parquet2");
    let cfg2 = test_config(&out_dir2, 5, 6, 2);
    let err = scan_blk_dir(&blocks_dir, &utxo_db, false, cfg2, true).expect_err("start above tip");
    let msg = format!("{err:#}");
    assert!(msg.contains("tip"), "unexpected error: {msg}");
}

#[test]
fn blk_dir_keep_utxo_db_and_recreate() {
    let fx = build_fixture();
    let tmp = tempfile::tempdir().unwrap();
    let blocks_dir = tmp.path().join("blocks");
    fs::create_dir_all(&blocks_dir).unwrap();
    write_blocks_file(
        &blocks_dir,
        "blk00000.dat",
        &[&fx.genesis, &fx.block1, &fx.block2a],
        0,
    );
    let utxo_db = tmp.path().join("custom-utxo.redb");

    let out1 = tmp.path().join("out1");
    let summary = scan_blk_dir(
        &blocks_dir,
        &utxo_db,
        true,
        test_config(&out1, 2, 2, 2),
        false,
    )
    .expect("scan with kept db");
    assert_eq!(summary.total_records, 1);
    assert!(utxo_db.exists(), "kept UTXO database must remain");
    assert!(fs::metadata(&utxo_db).unwrap().len() > 0);

    // Second run reuses the same db path (stale DB is recreated) and removes it.
    let out2 = tmp.path().join("out2");
    let summary = scan_blk_dir(
        &blocks_dir,
        &utxo_db,
        false,
        test_config(&out2, 1, 2, 3),
        false,
    )
    .expect("scan with removed db");
    assert_eq!(summary.total_records, 1);
    assert!(!utxo_db.exists(), "db must be removed unless kept");
    assert_fastcheck_ok(&out2, 3);
}

#[test]
fn blk_dir_rerun_with_different_shard_count_is_idempotent() {
    let fx = build_fixture();
    let tmp = tempfile::tempdir().unwrap();
    let blocks_dir = tmp.path().join("blocks");
    write_standard_blocks(&fx, &blocks_dir);
    let out_dir = tmp.path().join("parquet");
    let utxo_db = tmp.path().join("utxo.redb");

    let first = scan_blk_dir(
        &blocks_dir,
        &utxo_db,
        false,
        test_config(&out_dir, 2, 3, 3),
        false,
    )
    .unwrap();
    assert_eq!(first.total_records, 4);
    assert_fastcheck_ok(&out_dir, 3);

    let second = scan_blk_dir(
        &blocks_dir,
        &utxo_db,
        false,
        test_config(&out_dir, 2, 3, 5),
        false,
    )
    .unwrap();
    assert_eq!(second.total_records, 4);
    for shard in 0..5u16 {
        assert!(out_dir.join(shard_file_name(shard)).exists());
        assert!(out_dir.join(meta_file_name(shard)).exists());
    }
    assert_fastcheck_ok(&out_dir, 5);
}

#[test]
fn blk_dir_errors_without_blk_files() {
    let tmp = tempfile::tempdir().unwrap();
    let blocks_dir = tmp.path().join("empty-blocks");
    fs::create_dir_all(&blocks_dir).unwrap();
    let out_dir = tmp.path().join("parquet");
    let utxo_db = tmp.path().join("utxo.redb");
    let err = scan_blk_dir(
        &blocks_dir,
        &utxo_db,
        false,
        test_config(&out_dir, 0, 0, 2),
        false,
    )
    .expect_err("empty blocks directory must fail");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("blk*.dat"),
        "error should mention missing blk*.dat files: {msg}"
    );

    let missing_dir = tmp.path().join("does-not-exist");
    let err = scan_blk_dir(
        &missing_dir,
        &utxo_db,
        false,
        test_config(&out_dir, 0, 0, 2),
        false,
    )
    .expect_err("missing directory must fail");
    assert!(format!("{err:#}").contains("blocks directory"));
}

#[test]
fn blk_dir_errors_on_bad_file_framing() {
    let tmp = tempfile::tempdir().unwrap();
    let out_dir = tmp.path().join("parquet");
    let utxo_db = tmp.path().join("utxo.redb");

    // Unknown magic.
    let unknown = tmp.path().join("unknown");
    fs::create_dir_all(&unknown).unwrap();
    fs::write(
        unknown.join("blk00000.dat"),
        [0xde, 0xad, 0xbe, 0xef, 100, 0, 0, 0],
    )
    .unwrap();
    let err = scan_blk_dir(
        &unknown,
        &utxo_db,
        false,
        test_config(&out_dir, 0, 0, 2),
        false,
    )
    .expect_err("unknown magic must fail");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("magic") || msg.contains("unrecognized network"),
        "error should mention magic: {msg}"
    );

    // Truncated block body.
    let truncated = tmp.path().join("truncated");
    fs::create_dir_all(&truncated).unwrap();
    let mut bytes = Network::Regtest.magic().to_bytes().to_vec();
    bytes.extend_from_slice(&1000u32.to_le_bytes());
    bytes.extend_from_slice(&[0xaa; 12]);
    fs::write(truncated.join("blk00000.dat"), bytes).unwrap();
    let err = scan_blk_dir(
        &truncated,
        &utxo_db,
        false,
        test_config(&out_dir, 0, 0, 2),
        false,
    )
    .expect_err("truncated block must fail");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("truncated"),
        "error should mention truncation: {msg}"
    );
}

#[test]
fn blk_dir_errors_when_genesis_missing() {
    let fx = build_fixture();
    let tmp = tempfile::tempdir().unwrap();
    let blocks_dir = tmp.path().join("blocks");
    fs::create_dir_all(&blocks_dir).unwrap();
    // block1 references the regtest genesis, but genesis itself is absent.
    write_blocks_file(&blocks_dir, "blk00000.dat", &[&fx.block1], 0);

    let out_dir = tmp.path().join("parquet");
    let utxo_db = tmp.path().join("utxo.redb");
    let err = scan_blk_dir(
        &blocks_dir,
        &utxo_db,
        false,
        test_config(&out_dir, 0, 1, 2),
        false,
    )
    .expect_err("chain not rooted at genesis must fail");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("genesis"),
        "error should mention genesis: {msg}"
    );
}

#[test]
fn blk_dir_errors_on_merkle_mismatch() {
    let fx = build_fixture();
    let tmp = tempfile::tempdir().unwrap();
    let blocks_dir = tmp.path().join("blocks");
    fs::create_dir_all(&blocks_dir).unwrap();

    // Tamper with the body after the header was mined: header PoW still passes,
    // but the transaction list no longer matches the header's merkle root.
    let mut tampered = fx.block1.clone();
    tampered.txdata[0].output[0].value = Amount::from_sat(123);
    assert!(!tampered.check_merkle_root());
    write_blocks_file(&blocks_dir, "blk00000.dat", &[&fx.genesis, &tampered], 0);

    let out_dir = tmp.path().join("parquet");
    let utxo_db = tmp.path().join("utxo.redb");
    let err = scan_blk_dir(
        &blocks_dir,
        &utxo_db,
        false,
        test_config(&out_dir, 0, 1, 2),
        false,
    )
    .expect_err("merkle mismatch must fail");
    let msg = format!("{err:#}");
    assert!(
        msg.to_ascii_lowercase().contains("merkle"),
        "error should mention merkle: {msg}"
    );
}

#[test]
fn blk_dir_errors_on_missing_prevout() {
    let secp = Secp256k1::new();
    let kp1 = Keypair::from_seckey_slice(&secp, &[1u8; 32]).unwrap();
    let pk1 = kp1.x_only_public_key().0.serialize();

    let genesis = genesis_block(Network::Regtest);
    let cb1 = coinbase_tx(7, vec![p2tr_out(100_000, &pk1)]);
    let block1 = mine_block(&genesis, vec![cb1.clone()]);

    // Spend the same txid but a vout that does not exist.
    let mut bad_tx = spend_tx(
        OutPoint {
            txid: cb1.compute_txid(),
            vout: 9,
        },
        vec![p2tr_out(90_000, &pk1)],
    );
    let prevout = vec![p2tr_out(100_000, &pk1)];
    sign_keypath(&secp, &mut bad_tx, &prevout, 0, &kp1, 0x00, None);
    let cb2 = coinbase_tx(8, vec![p2tr_out(10_000, &pk1)]);
    let block2 = mine_block(&block1, vec![cb2, bad_tx]);

    let tmp = tempfile::tempdir().unwrap();
    let blocks_dir = tmp.path().join("blocks");
    fs::create_dir_all(&blocks_dir).unwrap();
    write_blocks_file(
        &blocks_dir,
        "blk00000.dat",
        &[&genesis, &block1, &block2],
        0,
    );

    let out_dir = tmp.path().join("parquet");
    let utxo_db = tmp.path().join("utxo.redb");
    let err = scan_blk_dir(
        &blocks_dir,
        &utxo_db,
        false,
        test_config(&out_dir, 0, 2, 2),
        false,
    )
    .expect_err("missing prevout must fail");
    let msg = format!("{err:#}");
    assert!(
        msg.to_ascii_lowercase().contains("prevout") || msg.to_ascii_lowercase().contains("utxo"),
        "error should mention missing prevout/UTXO: {msg}"
    );
    // The fixture spent txid but vout 9; make sure the error carries context.
    assert!(
        msg.contains("9"),
        "error should mention the missing vout: {msg}"
    );
}
