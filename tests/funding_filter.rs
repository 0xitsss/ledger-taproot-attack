//! End-to-end tests for `taproot-filter` against a mock Bitcoin Core JSON-RPC
//! server: both the `scantxoutset` and raw-block replay UTXO methods, Parquet
//! filtering, metadata, and original-file preservation.

use bitcoin::absolute::LockTime;
use bitcoin::block::Header;
use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::Hash as _;
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, Block, BlockHash, CompactTarget, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
    TxMerkleNode, TxOut, Txid, Witness,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use arrow::array::{
    Array, BooleanArray, FixedSizeBinaryArray, Int64Array, UInt16Array, UInt32Array, UInt8Array,
};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::arrow::ArrowWriter;
use taproot_audit::funding::{
    format_btc, format_summary, run_funding, FundingOptions, ShardFundingSummary, UtxoMethod,
};
use taproot_audit::model::Record;
use taproot_audit::output::{arrow_schema, meta_file_name, shard_file_name, ShardMeta};
use taproot_audit::rpc::RpcOptions;

fn p2tr_script(pubkey: &[u8; 32]) -> ScriptBuf {
    let mut bytes = vec![0x51, 0x20];
    bytes.extend_from_slice(pubkey);
    ScriptBuf::from_bytes(bytes)
}

fn test_record(pubkey: [u8; 32], height: u32, idx: u32, shard: u16) -> Record {
    Record {
        pubkey,
        sig: [0x11; 64],
        sighash_e: [0x22; 32],
        sighash_type: 0x00,
        txid: [height as u8; 32],
        input_index: idx,
        height,
        block_time: 1_700_000_000 + i64::from(height),
        is_keypath: true,
        shard,
    }
}

fn write_test_shard(path: &Path, records: &[Record]) {
    let schema = arrow_schema();
    let pubkey =
        FixedSizeBinaryArray::try_from_iter(records.iter().map(|r| r.pubkey.as_slice())).unwrap();
    let sig =
        FixedSizeBinaryArray::try_from_iter(records.iter().map(|r| r.sig.as_slice())).unwrap();
    let sighash_e =
        FixedSizeBinaryArray::try_from_iter(records.iter().map(|r| r.sighash_e.as_slice()))
            .unwrap();
    let sighash_type = UInt8Array::from(records.iter().map(|r| r.sighash_type).collect::<Vec<_>>());
    let txid =
        FixedSizeBinaryArray::try_from_iter(records.iter().map(|r| r.txid.as_slice())).unwrap();
    let input_index = UInt32Array::from(records.iter().map(|r| r.input_index).collect::<Vec<_>>());
    let height = UInt32Array::from(records.iter().map(|r| r.height).collect::<Vec<_>>());
    let block_time = Int64Array::from(records.iter().map(|r| r.block_time).collect::<Vec<_>>());
    let is_keypath = BooleanArray::from(records.iter().map(|r| r.is_keypath).collect::<Vec<_>>());
    let shard = UInt16Array::from(records.iter().map(|r| r.shard).collect::<Vec<_>>());
    let batch = arrow::record_batch::RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(pubkey),
            Arc::new(sig),
            Arc::new(sighash_e),
            Arc::new(sighash_type),
            Arc::new(txid),
            Arc::new(input_index),
            Arc::new(height),
            Arc::new(block_time),
            Arc::new(is_keypath),
            Arc::new(shard),
        ],
    )
    .unwrap();
    let file = File::create(path).unwrap();
    let mut writer = ArrowWriter::try_new(file, schema, None).unwrap();
    writer.write(&batch).unwrap();
    writer.close().unwrap();
}

fn read_test_shard(path: &Path) -> Vec<Record> {
    let file = File::open(path).unwrap();
    let reader = ParquetRecordBatchReaderBuilder::try_new(file)
        .unwrap()
        .with_batch_size(2)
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
        let height = batch
            .column(6)
            .as_any()
            .downcast_ref::<UInt32Array>()
            .unwrap();
        let shard = batch
            .column(9)
            .as_any()
            .downcast_ref::<UInt16Array>()
            .unwrap();
        for i in 0..batch.num_rows() {
            out.push(Record {
                pubkey: pubkey.value(i).try_into().unwrap(),
                height: height.value(i),
                shard: shard.value(i),
                ..test_record([0; 32], height.value(i), i as u32, shard.value(i))
            });
        }
    }
    out
}

fn read_meta(out_dir: &Path) -> ShardMeta {
    serde_json::from_slice(&fs::read(out_dir.join(meta_file_name(0))).unwrap()).unwrap()
}

struct MockRpc {
    chain: String,
    tip: u32,
    /// For scantxoutset: x-only key hex -> amounts in BTC string/number, one
    /// entry per unspent output.
    funded_scripts: HashMap<String, Vec<Value>>,
    hash_by_height: HashMap<u64, String>,
    raw_blocks: HashMap<String, String>,
    scantxoutset_calls: AtomicUsize,
    getblock_calls: AtomicUsize,
}

impl MockRpc {
    fn new(chain: &str, tip: u32) -> Self {
        Self {
            chain: chain.to_string(),
            tip,
            funded_scripts: HashMap::new(),
            hash_by_height: HashMap::new(),
            raw_blocks: HashMap::new(),
            scantxoutset_calls: AtomicUsize::new(0),
            getblock_calls: AtomicUsize::new(0),
        }
    }

    fn add_raw_block(&mut self, height: u32, block: Block) {
        let hash = block.block_hash().to_string();
        let raw_hex = hex::encode(serialize(&block));
        self.hash_by_height.insert(u64::from(height), hash.clone());
        self.raw_blocks.insert(hash, raw_hex);
    }
}

fn read_request(reader: &mut BufReader<TcpStream>) -> Option<Vec<u8>> {
    let mut line = String::new();
    if reader.read_line(&mut line).ok()? == 0 {
        return None;
    }
    let mut content_length = 0usize;
    loop {
        line.clear();
        if reader.read_line(&mut line).ok()? == 0 {
            return None;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("content-length:") {
            content_length = rest.trim().parse().ok()?;
        }
    }
    let mut body = vec![0u8; content_length];
    reader.read_exact(&mut body).ok()?;
    Some(body)
}

fn handle_connection(mut stream: TcpStream, state: Arc<MockRpc>) {
    let clone = match stream.try_clone() {
        Ok(c) => c,
        Err(_) => return,
    };
    let mut reader = BufReader::new(clone);
    while let Some(body) = read_request(&mut reader) {
        let request: Value = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => break,
        };
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let method = request["method"].as_str().unwrap_or("").to_string();
        let params = request["params"].as_array().cloned().unwrap_or_default();
        let outcome: Result<Value, (i32, String)> = match method.as_str() {
            "getblockchaininfo" => Ok(json!({
                "chain": state.chain,
                "blocks": state.tip,
                "headers": state.tip,
                "initialblockdownload": false,
                "pruned": false,
            })),
            "getblockhash" => match params.first().and_then(|v| v.as_u64()) {
                Some(h) => match state.hash_by_height.get(&h) {
                    Some(hash) => Ok(json!(hash)),
                    None => Err((-8, "Block height out of range".to_string())),
                },
                None => Err((-8, "Invalid height".to_string())),
            },
            "getblock" => {
                state.getblock_calls.fetch_add(1, Ordering::SeqCst);
                if params.get(1).and_then(|v| v.as_u64()) != Some(0) {
                    Err((-8, "test mock expects verbosity 0".to_string()))
                } else {
                    let hash = params.first().and_then(|v| v.as_str()).unwrap_or("");
                    match state.raw_blocks.get(hash) {
                        Some(hex) => Ok(Value::String(hex.clone())),
                        None => Err((-5, "Block not found".to_string())),
                    }
                }
            }
            "scantxoutset" => {
                state.scantxoutset_calls.fetch_add(1, Ordering::SeqCst);
                if params.first().and_then(|v| v.as_str()) != Some("start") {
                    Err((-8, "expected start".to_string()))
                } else {
                    let descriptors = params
                        .get(1)
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    let mut unspents = Vec::new();
                    let mut bad_descriptor = None;
                    for desc in descriptors {
                        let Some(desc) = desc.as_str() else {
                            continue;
                        };
                        let Some(key_hex) = desc
                            .strip_prefix("rawtr(")
                            .and_then(|s| s.strip_suffix(')'))
                        else {
                            bad_descriptor = Some(format!("bad descriptor {desc}"));
                            break;
                        };
                        if let Some(amounts) = state.funded_scripts.get(key_hex) {
                            for (vout, amount) in amounts.iter().enumerate() {
                                unspents.push(json!({
                                    "txid": "44".repeat(32),
                                    "vout": vout,
                                    "scriptPubKey": format!("5120{key_hex}"),
                                    "desc": format!("rawtr({key_hex})#test"),
                                    "amount": amount,
                                    "height": 800_000u32,
                                }));
                            }
                        }
                    }
                    if let Some(message) = bad_descriptor {
                        Err((-8, message))
                    } else {
                        Ok(json!({
                            "success": true,
                            "txouts": 123,
                            "height": state.tip,
                            "bestblock": "00".repeat(32),
                            "unspents": unspents,
                            "total_amount": 0,
                        }))
                    }
                }
            }
            other => Err((-32601, format!("Method not found: {other}"))),
        };
        let response = match outcome {
            Ok(result) => json!({"jsonrpc":"2.0","result":result,"error":null,"id":id}),
            Err((code, message)) => json!({
                "jsonrpc": "2.0",
                "result": null,
                "error": {"code": code, "message": message},
                "id": id
            }),
        };
        let body = serde_json::to_vec(&response).unwrap();
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        if stream.write_all(header.as_bytes()).is_err() || stream.write_all(&body).is_err() {
            break;
        }
        let _ = stream.flush();
    }
}

fn start_mock(state: MockRpc) -> (String, Arc<MockRpc>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(state);
    let shared = state.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    let state = shared.clone();
                    thread::spawn(move || handle_connection(stream, state));
                }
                Err(_) => break,
            }
        }
    });
    (format!("http://{addr}"), state)
}

fn options(input: &Path, out_dir: &Path, url: String, method: UtxoMethod) -> FundingOptions {
    FundingOptions {
        input: input.to_path_buf(),
        out_dir: out_dir.to_path_buf(),
        rpc: RpcOptions {
            url,
            user: Some("bitcoin".to_string()),
            pass: Some("bitcoin".to_string()),
            timeout_secs: 30,
            max_attempts: 2,
            retry_base_delay_ms: 1,
        },
        method,
        auto_rpc_max_keys: 100,
        chunk_blocks: 10,
        threads: 2,
        start_height: None,
        overwrite: false,
    }
}

fn input_fixture(root: &Path) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let a = [0x01; 32];
    let b = [0x02; 32];
    let c = [0x03; 32];
    let in_dir = root.join("in");
    fs::create_dir_all(&in_dir).unwrap();
    let records = vec![
        test_record(a, 100, 0, 0),
        test_record(a, 101, 1, 0),
        test_record(b, 102, 0, 0),
        test_record(c, 103, 0, 0),
        test_record(c, 104, 1, 0),
    ];
    write_test_shard(&in_dir.join(shard_file_name(0)), &records);
    (a, b, c)
}

#[test]
fn scantxoutset_keeps_only_funded_key_records() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, _b, c) = input_fixture(tmp.path());
    let mut mock = MockRpc::new("main", 980_000);
    mock.funded_scripts
        .insert(hex::encode(a), vec![json!("0.50000000")]);
    mock.funded_scripts
        .insert(hex::encode(c), vec![json!(1.25)]);
    let (url, state) = start_mock(mock);
    let out_dir = tmp.path().join("out");

    let summary = run_funding(&options(
        &tmp.path().join("in"),
        &out_dir,
        url,
        UtxoMethod::Auto,
    ))
    .unwrap();

    assert_eq!(state.scantxoutset_calls.load(Ordering::SeqCst), 1);
    assert_eq!(state.getblock_calls.load(Ordering::SeqCst), 0);
    assert_eq!(summary.method_used, "scantxoutset");
    assert_eq!(summary.unique_pubkeys, 3);
    assert_eq!(summary.funded_pubkeys, 2);
    assert_eq!(summary.funded_utxos, 2);
    assert_eq!(summary.funded_balance_sats, 175_000_000);
    assert_eq!(summary.funded_balance_btc(), "1.75000000 BTC");
    assert_eq!(
        summary.shard_balances,
        vec![ShardFundingSummary {
            shard: 0,
            funded_pubkeys: 2,
            balance_sats: 175_000_000,
        }]
    );
    assert_eq!(summary.kept_records, 4);
    assert_eq!(summary.kept_shards, 1);

    let summary_text = format_summary(&summary);
    assert!(summary_text.contains("funded balance:       1.75000000 BTC"));
    assert!(summary_text.contains("shard_00"));
    assert!(summary_text.contains("2 funded keys, 1.75000000 BTC"));
    assert!(!summary_text.contains(" sats"));
    assert!(!summary_text.contains(" bits"));

    let records = read_test_shard(&out_dir.join(shard_file_name(0)));
    assert_eq!(records.len(), 4);
    assert_eq!(records.iter().filter(|r| r.pubkey == a).count(), 2);
    assert_eq!(records.iter().filter(|r| r.pubkey == c).count(), 2);
    assert!(!records.iter().any(|r| r.pubkey == [0x02; 32]));
    assert_eq!(
        records.iter().map(|r| r.height).collect::<Vec<_>>(),
        vec![100, 101, 103, 104]
    );

    let meta = read_meta(&out_dir);
    assert_eq!(meta.shard, 0);
    assert_eq!(meta.record_count, 4);
    assert_eq!(meta.unique_pubkey_count, 2);
    assert_eq!(meta.height_min, Some(100));
    assert_eq!(meta.height_max, Some(104));
    assert_eq!(meta.signatures_per_key_histogram.get(&2), Some(&2));

    // Original shard is untouched (5 records remain).
    assert_eq!(
        read_test_shard(&tmp.path().join("in").join(shard_file_name(0))).len(),
        5
    );
}

#[test]
fn replay_tracks_created_and_spent_target_outputs_across_chunks() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b, c) = input_fixture(tmp.path());
    let txid0 = Txid::from_byte_array([0x55; 32]);
    let txid1 = Txid::from_byte_array([0x66; 32]);

    // Block 0: coinbase-like transaction creates A (vout 0) and B (vout 1).
    let tx0 = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: p2tr_script(&a),
            },
            TxOut {
                value: Amount::from_sat(60_000),
                script_pubkey: p2tr_script(&b),
            },
            TxOut {
                value: Amount::from_sat(5_000),
                script_pubkey: p2tr_script(&b),
            },
        ],
    };
    // Block 1: spend A's outpoint and create C.
    let tx1 = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: tx0.compute_txid(),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(40_000),
            script_pubkey: p2tr_script(&c),
        }],
    };
    let header = Header {
        version: bitcoin::block::Version::ONE,
        prev_blockhash: BlockHash::all_zeros(),
        merkle_root: TxMerkleNode::all_zeros(),
        time: 0,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    let block0 = Block {
        header,
        txdata: vec![tx0],
    };
    let block1 = Block {
        header: Header { time: 1, ..header },
        txdata: vec![tx1],
    };

    let mut mock = MockRpc::new("regtest", 1);
    mock.add_raw_block(0, block0);
    mock.add_raw_block(1, block1);
    let (url, state) = start_mock(mock);
    let out_dir = tmp.path().join("out");

    let mut opts = options(&tmp.path().join("in"), &out_dir, url, UtxoMethod::Replay);
    // Force two chunks so cross-chunk add/remove behavior is exercised.
    opts.chunk_blocks = 1;
    let summary = run_funding(&opts).unwrap();

    assert_eq!(state.scantxoutset_calls.load(Ordering::SeqCst), 0);
    assert_eq!(state.getblock_calls.load(Ordering::SeqCst), 2);
    assert_eq!(summary.method_used, "block-replay");
    assert_eq!(summary.funded_pubkeys, 2);
    assert_eq!(summary.funded_utxos, 3);
    assert_eq!(summary.funded_balance_sats, 105_000);
    assert_eq!(summary.funded_balance_btc(), "0.00105000 BTC");
    assert_eq!(
        summary.shard_balances,
        vec![ShardFundingSummary {
            shard: 0,
            funded_pubkeys: 2,
            balance_sats: 105_000,
        }]
    );
    assert_eq!(summary.kept_records, 3);

    let records = read_test_shard(&out_dir.join(shard_file_name(0)));
    assert_eq!(records.len(), 3);
    assert!(records.iter().any(|r| r.pubkey == b));
    assert_eq!(records.iter().filter(|r| r.pubkey == c).count(), 2);
    assert!(!records.iter().any(|r| r.pubkey == a));
    let _ = txid0;
    let _ = txid1;

    let meta = read_meta(&out_dir);
    assert_eq!(meta.record_count, 3);
    assert_eq!(meta.unique_pubkey_count, 2);
    assert_eq!(meta.signatures_per_key_histogram.get(&1), Some(&1));
    assert_eq!(meta.signatures_per_key_histogram.get(&2), Some(&1));
}

#[test]
fn auto_mode_uses_replay_above_key_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b, c) = input_fixture(tmp.path());
    let tx0 = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: p2tr_script(&a),
        }],
    };
    let block = Block {
        header: Header {
            version: bitcoin::block::Version::ONE,
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 0,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        },
        txdata: vec![tx0],
    };
    let mut mock = MockRpc::new("regtest", 0);
    mock.add_raw_block(0, block);
    let (url, state) = start_mock(mock);
    let out_dir = tmp.path().join("out");
    let mut opts = options(&tmp.path().join("in"), &out_dir, url, UtxoMethod::Auto);
    opts.auto_rpc_max_keys = 2; // three keys -> replay
    let summary = run_funding(&opts).unwrap();

    assert_eq!(state.scantxoutset_calls.load(Ordering::SeqCst), 0);
    assert_eq!(summary.method_used, "block-replay");
    assert_eq!(summary.funded_pubkeys, 1);
    assert_eq!(summary.funded_balance_sats, 50_000);
    assert_eq!(summary.funded_balance_btc(), "0.00050000 BTC");
    let records = read_test_shard(&out_dir.join(shard_file_name(0)));
    assert_eq!(records.len(), 2);
    assert!(records.iter().all(|r| r.pubkey == a));
    assert!(records.iter().all(|r| r.pubkey != b && r.pubkey != c));
}

#[test]
fn per_shard_balances_use_btc_and_sum_all_unspent_outputs() {
    let tmp = tempfile::tempdir().unwrap();
    let a = [0x11; 32];
    let b = [0x22; 32];
    let c = [0x33; 32];
    let in_dir = tmp.path().join("in");
    fs::create_dir_all(&in_dir).unwrap();
    write_test_shard(
        &in_dir.join(shard_file_name(0)),
        &[test_record(a, 100, 0, 0), test_record(b, 101, 1, 0)],
    );
    write_test_shard(
        &in_dir.join(shard_file_name(1)),
        &[test_record(c, 102, 0, 1)],
    );

    let mut mock = MockRpc::new("main", 980_000);
    mock.funded_scripts.insert(
        hex::encode(a),
        vec![json!("0.25000000"), json!("0.50000000")],
    );
    mock.funded_scripts
        .insert(hex::encode(b), vec![json!("0.12500000")]);
    let (url, _state) = start_mock(mock);
    let out_dir = tmp.path().join("out");

    let summary = run_funding(&options(&in_dir, &out_dir, url, UtxoMethod::RpcScan)).unwrap();

    assert_eq!(summary.funded_pubkeys, 2);
    assert_eq!(summary.funded_utxos, 3);
    assert_eq!(summary.funded_balance_sats, 87_500_000);
    assert_eq!(summary.funded_balance_btc(), "0.87500000 BTC");
    assert_eq!(
        summary.shard_balances,
        vec![
            ShardFundingSummary {
                shard: 0,
                funded_pubkeys: 2,
                balance_sats: 87_500_000,
            },
            ShardFundingSummary {
                shard: 1,
                funded_pubkeys: 0,
                balance_sats: 0,
            },
        ]
    );
    assert_eq!(summary.kept_records, 2);
    assert_eq!(summary.kept_shards, 1);

    let text = format_summary(&summary);
    assert!(text.contains("funded balance:       0.87500000 BTC"));
    assert!(text.contains("shard_00"));
    assert!(text.contains("2 funded keys, 0.87500000 BTC"));
    assert!(text.contains("shard_01"));
    assert!(text.contains("0 funded keys, 0.00000000 BTC"));
    assert!(!text.contains(" sats"));
    assert!(!text.contains(" bits"));
}

#[test]
fn btc_formatting_is_exact() {
    assert_eq!(format_btc(0), "0.00000000 BTC");
    assert_eq!(format_btc(1), "0.00000001 BTC");
    assert_eq!(format_btc(100_000_000), "1.00000000 BTC");
    assert_eq!(format_btc(123_456_789), "1.23456789 BTC");
    assert_eq!(format_btc(2_100_000_000_000_000), "21000000.00000000 BTC");
}
