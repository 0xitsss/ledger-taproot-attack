//! End-to-end scan test against a mock bitcoind JSON-RPC HTTP server.
//!
//! The mock speaks enough of Bitcoin Core's RPC (`getblockchaininfo`,
//! `getblockhash`, `getblock <hash> 3`) to drive `scan_rpc` through real HTTP,
//! JSON decoding, tx hex deserialization, prevout resolution, BIP341 sighash,
//! BIP340 verification, run files, k-way merge, Parquet and metadata.

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{All, Keypair, Message, Secp256k1, XOnlyPublicKey};
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use arrow::array::{
    BooleanArray, FixedSizeBinaryArray, Int64Array, UInt16Array, UInt32Array, UInt8Array,
};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use taproot_audit::extract::{compute_keypath_sighash, verify_bip340};
use taproot_audit::model::{shard_for_pubkey, Record};
use taproot_audit::output::{meta_file_name, shard_file_name, ShardMeta};
use taproot_audit::rpc::RpcOptions;
use taproot_audit::scan::{scan_rpc, ScanConfig};

// ---------------------------------------------------------------------------
// Synthetic chain construction
// ---------------------------------------------------------------------------

fn p2tr_script(pubkey: &[u8; 32]) -> ScriptBuf {
    let mut bytes = vec![0x51, 0x20];
    bytes.extend_from_slice(pubkey);
    ScriptBuf::from_bytes(bytes)
}

fn p2wpkh_script() -> ScriptBuf {
    let mut bytes = vec![0x00, 0x14];
    bytes.extend_from_slice(&[0x33; 20]);
    ScriptBuf::from_bytes(bytes)
}

struct InputSpec {
    prevout: TxOut,
    /// Some(keypair) signs this input as a P2TR key-path spend.
    keypair: Option<Keypair>,
    annex: Option<Vec<u8>>,
    sighash_type: u8,
}

fn make_tx(secp: &Secp256k1<All>, inputs: &[InputSpec], outputs: Vec<TxOut>) -> Transaction {
    let mut tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: (0..inputs.len())
            .map(|i| TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([0xab; 32]),
                    vout: i as u32,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            })
            .collect(),
        output: outputs,
    };
    let prevouts: Vec<TxOut> = inputs.iter().map(|i| i.prevout.clone()).collect();
    for (index, spec) in inputs.iter().enumerate() {
        let Some(keypair) = &spec.keypair else {
            continue;
        };
        let sighash = compute_keypath_sighash(
            &tx,
            &prevouts,
            index,
            spec.sighash_type,
            spec.annex.as_deref(),
        )
        .expect("sighash");
        let sig = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(sighash), keypair)
            .serialize();
        let mut sig_bytes = sig.to_vec();
        if spec.sighash_type != 0x00 {
            sig_bytes.push(spec.sighash_type);
        }
        let mut elements = vec![sig_bytes];
        if let Some(annex) = &spec.annex {
            elements.push(annex.clone());
        }
        tx.input[index].witness = Witness::from_slice(&elements);
    }
    tx
}

fn btc_json_number(sats: u64) -> Value {
    let text = format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000);
    serde_json::from_str(&text).expect("valid JSON number")
}

fn tx_to_verbose_json(tx: &Transaction, prevouts: &[TxOut]) -> Value {
    let vin: Vec<Value> = tx
        .input
        .iter()
        .zip(prevouts.iter())
        .map(|(input, prevout)| {
            json!({
                "txid": input.previous_output.txid.to_string(),
                "vout": input.previous_output.vout,
                "prevout": {
                    "value": btc_json_number(prevout.value.to_sat()),
                    "scriptPubKey": { "hex": hex::encode(prevout.script_pubkey.as_bytes()) }
                }
            })
        })
        .collect();
    json!({
        "txid": tx.compute_txid().to_string(),
        "hex": hex::encode(serialize(tx)),
        "vin": vin,
    })
}

fn block_to_verbose_json(height: u32, time: u64, txs: &[(Transaction, Vec<TxOut>)]) -> Value {
    let mut tx_json = vec![json!({
        // The scanner recognizes the coinbase input marker.
        "txid": "00".repeat(32),
        "hex": "",
        "vin": [{ "coinbase": "00", "sequence": 4294967295u64 }]
    })];
    for (tx, prevouts) in txs {
        tx_json.push(tx_to_verbose_json(tx, prevouts));
    }
    json!({
        "hash": format!("{:064x}", 0xb10c_0000u64 + u64::from(height)),
        "height": height,
        "time": time,
        "tx": tx_json,
    })
}

// ---------------------------------------------------------------------------
// Mock JSON-RPC HTTP server
// ---------------------------------------------------------------------------

struct MockChain {
    chain: String,
    tip: u32,
    blocks_by_hash: HashMap<String, Value>,
    hash_by_height: HashMap<u64, String>,
    /// Number of upcoming `getblock` calls that fail with a transient -28 error.
    fail_getblock: AtomicUsize,
    requests: AtomicUsize,
}

fn read_request(reader: &mut BufReader<TcpStream>) -> Option<(String, Vec<u8>)> {
    let mut line = String::new();
    if reader.read_line(&mut line).ok()? == 0 {
        return None;
    }
    let request_line = line.clone();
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
    Some((request_line, body))
}

fn handle_connection(mut stream: TcpStream, chain: Arc<MockChain>) {
    let clone = match stream.try_clone() {
        Ok(c) => c,
        Err(_) => return,
    };
    let mut reader = BufReader::new(clone);
    while let Some((_line, body)) = read_request(&mut reader) {
        let request: Value = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => break,
        };
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let method = request["method"].as_str().unwrap_or("").to_string();
        let params = request["params"].as_array().cloned().unwrap_or_default();
        chain.requests.fetch_add(1, Ordering::SeqCst);

        let outcome: Result<Value, (i32, String)> = match method.as_str() {
            "getblockchaininfo" => Ok(json!({
                "chain": chain.chain,
                "blocks": chain.tip,
                "headers": chain.tip,
                "initialblockdownload": false,
                "pruned": false,
            })),
            "getblockhash" => match params.first().and_then(|v| v.as_u64()) {
                Some(height) => match chain.hash_by_height.get(&height) {
                    Some(hash) => Ok(json!(hash)),
                    None => Err((-8, "Block height out of range".to_string())),
                },
                None => Err((-8, "Invalid height".to_string())),
            },
            "getblock" => {
                let fail = if chain.fail_getblock.load(Ordering::SeqCst) > 0 {
                    chain.fail_getblock.fetch_sub(1, Ordering::SeqCst);
                    true
                } else {
                    false
                };
                if fail {
                    Err((-28, "Loading block index...".to_string()))
                } else {
                    let hash = params.first().and_then(|v| v.as_str()).unwrap_or("");
                    match chain.blocks_by_hash.get(hash) {
                        Some(block) => Ok(block.clone()),
                        None => Err((-5, "Block not found".to_string())),
                    }
                }
            }
            other => Err((-32601, format!("Method not found: {other}"))),
        };

        let response = match outcome {
            Ok(result) => json!({"jsonrpc": "2.0", "result": result, "error": null, "id": id}),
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

fn start_mock(chain: MockChain) -> (String, Arc<MockChain>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock RPC");
    let addr = listener.local_addr().unwrap();
    let chain = Arc::new(chain);
    let shared = chain.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    let chain = shared.clone();
                    thread::spawn(move || handle_connection(stream, chain));
                }
                Err(_) => break,
            }
        }
    });
    (format!("http://{addr}"), chain)
}

// ---------------------------------------------------------------------------
// Parquet reading helpers
// ---------------------------------------------------------------------------

fn read_shard(path: &std::path::Path) -> Vec<Record> {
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

// ---------------------------------------------------------------------------
// Test fixture
// ---------------------------------------------------------------------------

struct ExpectedRecord {
    pubkey: [u8; 32],
    height: u32,
    txid: [u8; 32],
    input_index: u32,
}

struct Fixture {
    chain: MockChain,
    expected: Vec<ExpectedRecord>,
    keypairs: Vec<Keypair>,
}

fn build_fixture() -> Fixture {
    let secp = Secp256k1::new();
    let mut keypairs = Vec::new();
    for seed in 1u8..=4 {
        keypairs.push(Keypair::from_seckey_slice(&secp, &[seed; 32]).unwrap());
    }
    let xonly: Vec<XOnlyPublicKey> = keypairs.iter().map(|k| k.x_only_public_key().0).collect();
    let pubkey = |i: usize| xonly[i].serialize();
    let prevout = |i: usize, sats: u64| TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: p2tr_script(&pubkey(i)),
    };
    let non_p2tr = TxOut {
        value: Amount::from_sat(77_000),
        script_pubkey: p2wpkh_script(),
    };
    let out_script = p2tr_script(&[0x99; 32]);

    // Height 101:
    //  tx_a: [P2TR(A), default sighash 0x00]
    //  tx_b: [P2TR(B) with annex + saisage 0x81, P2WPKH]
    let tx_a = make_tx(
        &secp,
        &[InputSpec {
            prevout: prevout(0, 100_000),
            keypair: Some(keypairs[0]),
            annex: None,
            sighash_type: 0x00,
        }],
        vec![TxOut {
            value: Amount::from_sat(90_000),
            script_pubkey: out_script.clone(),
        }],
    );
    let tx_b = make_tx(
        &secp,
        &[
            InputSpec {
                prevout: prevout(1, 200_000),
                keypair: Some(keypairs[1]),
                annex: Some(vec![0x50, 0xde, 0xad, 0xbe, 0xef]),
                sighash_type: 0x81,
            },
            InputSpec {
                prevout: non_p2tr.clone(),
                keypair: None,
                annex: None,
                sighash_type: 0,
            },
        ],
        vec![TxOut {
            value: Amount::from_sat(260_000),
            script_pubkey: out_script.clone(),
        }],
    );

    // Height 102:
    //  tx_c: [P2TR(A) SIGHASH_NONE 0x02, P2TR(C) default 0x00]  (two records)
    //  tx_d: [P2TR(D)] with one tampered signature byte -> invalid
    //  tx_e: [P2TR(C)] with a script-path witness -> skipped
    let tx_c = make_tx(
        &secp,
        &[
            InputSpec {
                prevout: prevout(0, 150_000),
                keypair: Some(keypairs[0]),
                annex: None,
                sighash_type: 0x02,
            },
            InputSpec {
                prevout: prevout(2, 250_000),
                keypair: Some(keypairs[2]),
                annex: None,
                sighash_type: 0x00,
            },
        ],
        vec![TxOut {
            value: Amount::from_sat(390_000),
            script_pubkey: out_script.clone(),
        }],
    );
    let mut tx_d = make_tx(
        &secp,
        &[InputSpec {
            prevout: prevout(3, 120_000),
            keypair: Some(keypairs[3]),
            annex: None,
            sighash_type: 0x00,
        }],
        vec![TxOut {
            value: Amount::from_sat(110_000),
            script_pubkey: out_script.clone(),
        }],
    );
    {
        let mut witness = tx_d.input[0].witness.to_vec();
        witness[0][7] ^= 0x01;
        tx_d.input[0].witness = Witness::from_slice(&witness);
    }
    let mut tx_e = make_tx(
        &secp,
        &[InputSpec {
            prevout: prevout(2, 80_000),
            keypair: None,
            annex: None,
            sighash_type: 0,
        }],
        vec![TxOut {
            value: Amount::from_sat(70_000),
            script_pubkey: out_script.clone(),
        }],
    );
    tx_e.input[0].witness = Witness::from_slice(&[vec![0x11; 64], vec![0x51, 0x20, 0x01]]);

    let t101 = 1_700_000_101u64;
    let t102 = 1_700_000_102u64;
    let block100 = block_to_verbose_json(100, 1_700_000_100, &[]);
    let block101 = block_to_verbose_json(
        101,
        t101,
        &[
            (tx_a.clone(), vec![prevout(0, 100_000)]),
            (tx_b.clone(), vec![prevout(1, 200_000), non_p2tr.clone()]),
        ],
    );
    let block102 = block_to_verbose_json(
        102,
        t102,
        &[
            (tx_c.clone(), vec![prevout(0, 150_000), prevout(2, 250_000)]),
            (tx_d.clone(), vec![prevout(3, 120_000)]),
            (tx_e.clone(), vec![prevout(2, 80_000)]),
        ],
    );

    let mut blocks_by_hash = HashMap::new();
    let mut hash_by_height = HashMap::new();
    for (h, b) in [(100u32, block100), (101, block101), (102, block102)] {
        let hash = b["hash"].as_str().unwrap().to_string();
        hash_by_height.insert(u64::from(h), hash.clone());
        blocks_by_hash.insert(hash, b);
    }

    let txid_a = tx_a.compute_txid().to_byte_array();
    let txid_b = tx_b.compute_txid().to_byte_array();
    let txid_c = tx_c.compute_txid().to_byte_array();
    let expected = vec![
        ExpectedRecord {
            pubkey: pubkey(0),
            height: 101,
            txid: txid_a,
            input_index: 0,
        },
        ExpectedRecord {
            pubkey: pubkey(1),
            height: 101,
            txid: txid_b,
            input_index: 0,
        },
        ExpectedRecord {
            pubkey: pubkey(0),
            height: 102,
            txid: txid_c,
            input_index: 0,
        },
        ExpectedRecord {
            pubkey: pubkey(2),
            height: 102,
            txid: txid_c,
            input_index: 1,
        },
    ];

    Fixture {
        chain: MockChain {
            chain: "main".to_string(),
            tip: 102,
            blocks_by_hash,
            hash_by_height,
            fail_getblock: AtomicUsize::new(0),
            requests: AtomicUsize::new(0),
        },
        expected,
        keypairs,
    }
}

fn read_meta(out_dir: &std::path::Path, shard: u16) -> ShardMeta {
    serde_json::from_slice(&std::fs::read(out_dir.join(meta_file_name(shard))).unwrap()).unwrap()
}

fn collect_all_records(out_dir: &std::path::Path, shards: u16) -> Vec<Record> {
    let mut all = Vec::new();
    for shard in 0..shards {
        let records = read_shard(&out_dir.join(shard_file_name(shard)));
        for r in &records {
            assert_eq!(r.shard, shard);
        }
        all.extend(records);
    }
    all
}

#[test]
fn scan_rpc_end_to_end_mock_bitcoind() {
    let fixture = build_fixture();
    let (url, mock) = start_mock(fixture.chain);
    let tmp = tempfile::tempdir().unwrap();
    let out_dir = tmp.path().join("parquet");
    let shards = 4u16;
    let opts = RpcOptions {
        url,
        user: Some("user".to_string()),
        pass: Some("pass".to_string()),
        timeout_secs: 10,
        max_attempts: 3,
        retry_base_delay_ms: 1,
    };
    let cfg = ScanConfig {
        start_height: 100,
        end_height: 102,
        shards,
        out_dir: out_dir.clone(),
        chunk_blocks: 2, // chunks: [100,101], [102] -> multi-run shards
        threads: 2,
    };
    let summary = scan_rpc(opts.clone(), cfg.clone(), false).expect("scan succeeds");

    assert_eq!(summary.start_height, 100);
    assert_eq!(summary.end_height, 102);
    assert_eq!(summary.blocks_scanned, 3);
    assert_eq!(summary.total_records, 4);
    assert_eq!(summary.unique_pubkeys, 3);
    assert_eq!(summary.height_min, Some(101));
    assert_eq!(summary.height_max, Some(102));
    assert_eq!(summary.max_signatures_per_key, 2);
    assert_eq!(summary.stats.txs, 5);
    assert_eq!(summary.stats.inputs, 7);
    assert_eq!(summary.stats.p2tr_inputs, 6);
    assert_eq!(summary.stats.records, 4);
    assert_eq!(summary.stats.script_path, 1);
    assert_eq!(summary.stats.invalid_signatures, 1);
    assert_eq!(summary.stats.malformed, 0);
    assert_eq!(summary.stats.rejected(), 1);

    // Temporary run files are removed after a successful scan.
    assert!(!out_dir.join(".runs").exists());

    // Every shard file + meta exists, even unused shards.
    let mut all_records = Vec::new();
    let mut total_meta_records = 0u64;
    let mut total_unique = 0u64;
    for shard in 0..shards {
        assert!(out_dir.join(shard_file_name(shard)).exists());
        assert!(out_dir.join(meta_file_name(shard)).exists());
        let records = read_shard(&out_dir.join(shard_file_name(shard)));
        let meta = read_meta(&out_dir, shard);
        assert_eq!(meta.shard, shard);
        assert_eq!(meta.record_count, records.len() as u64);
        assert_eq!(
            records.iter().filter(|r| r.pubkey == [0u8; 32]).count(),
            0,
            "no zero pubkeys expected"
        );
        // Sorted by (pubkey, height, txid, input_index) and shard-consistent.
        for w in records.windows(2) {
            assert!(w[0].sort_key() <= w[1].sort_key());
        }
        for r in &records {
            assert_eq!(r.shard, shard);
            assert_eq!(r.shard, shard_for_pubkey(&r.pubkey, shards));
            assert!(r.is_keypath);
            // Every stored signature re-verifies against the stored sighash.
            let secp = Secp256k1::verification_only();
            assert!(
                verify_bip340(&secp, &r.pubkey, &r.sig, &r.sighash_e),
                "BIP340 re-verification failed for {r:?}"
            );
            assert_eq!(
                r.sighash_type,
                match r.sighash_type {
                    0x00 | 0x01 | 0x02 | 0x03 | 0x81 | 0x82 | 0x83 => r.sighash_type,
                    other => panic!("unexpected sighash type {other:#04x}"),
                }
            );
        }
        total_meta_records += meta.record_count;
        total_unique += meta.unique_pubkey_count;
        all_records.extend(records);
    }
    assert_eq!(total_meta_records, 4);
    assert_eq!(total_unique, 3);

    // Cross-check against the expected fixture records (pubkey/height/txid/input).
    all_records.sort_by_key(|r| r.sort_key());
    let mut expected: Vec<([u8; 32], u32, [u8; 32], u32)> = fixture
        .expected
        .iter()
        .map(|e| (e.pubkey, e.height, e.txid, e.input_index))
        .collect();
    expected.sort();
    let got: Vec<_> = all_records
        .iter()
        .map(|r| (r.pubkey, r.height, r.txid, r.input_index))
        .collect();
    assert_eq!(got, expected);

    // Check sighash types at their specific (height, input) slots.
    let find = |height: u32, input_index: u32| {
        all_records
            .iter()
            .find(|r| r.height == height && r.input_index == input_index)
            .unwrap_or_else(|| panic!("missing record height={height} input={input_index}"))
    };
    // Height 101, input 0, key A (tx_a) uses the default sighash.
    let key_a0 = fixture.keypairs[0].x_only_public_key().0.serialize();
    assert_eq!(find(101, 0).pubkey, key_a0);
    assert_eq!(find(101, 0).sighash_type, 0x00);
    let key_b = fixture.keypairs[1].x_only_public_key().0.serialize();
    let rec_b = all_records
        .iter()
        .find(|r| r.pubkey == key_b)
        .expect("key B record");
    assert_eq!(rec_b.sighash_type, 0x81);
    assert_eq!(rec_b.height, 101);
    assert_eq!(rec_b.block_time, 1_700_000_101);
    let key_a = fixture.keypairs[0].x_only_public_key().0.serialize();
    let rec_a_101 = all_records
        .iter()
        .find(|r| r.pubkey == key_a && r.height == 101)
        .unwrap();
    assert_eq!(rec_a_101.sighash_type, 0x00);
    assert_eq!(rec_a_101.block_time, 1_700_000_101);
    let rec_a_102 = all_records
        .iter()
        .find(|r| r.pubkey == key_a && r.height == 102)
        .unwrap();
    assert_eq!(rec_a_102.sighash_type, 0x02);
    assert_eq!(rec_a_102.block_time, 1_700_000_102);
    assert_eq!(rec_a_102.input_index, 0);
    let key_c = fixture.keypairs[2].x_only_public_key().0.serialize();
    let rec_c = all_records.iter().find(|r| r.pubkey == key_c).unwrap();
    assert_eq!(rec_c.input_index, 1);
    assert_eq!(rec_c.sighash_type, 0x00);
    // Invalid and script-path inputs never produce records.
    let key_d = fixture.keypairs[3].x_only_public_key().0.serialize();
    assert!(all_records.iter().all(|r| r.pubkey != key_d));

    // Metadata histogram: key A has 2 signatures, keys B and C have 1 each.
    for shard in 0..shards {
        let meta = read_meta(&out_dir, shard);
        let records = read_shard(&out_dir.join(shard_file_name(shard)));
        let mut per_key: HashMap<[u8; 32], u64> = HashMap::new();
        for r in &records {
            *per_key.entry(r.pubkey).or_insert(0) += 1;
        }
        let mut hist: std::collections::BTreeMap<u64, u64> = std::collections::BTreeMap::new();
        for n in per_key.values() {
            *hist.entry(*n).or_insert(0) += 1;
        }
        assert_eq!(meta.signatures_per_key_histogram, hist);
        assert_eq!(meta.unique_pubkey_count, per_key.len() as u64);
    }

    // The mock saw getblockchaininfo + getblockhash/getblock for each of 3 heights.
    assert!(mock.requests.load(Ordering::SeqCst) > 2 * 3);

    // Rerun with a different shard count into the same directory: old files are
    // removed, new shards overwrite idempotently.
    let mut cfg2 = cfg.clone();
    cfg2.shards = 2;
    let summary2 = scan_rpc(opts.clone(), cfg2, false).expect("rerun succeeds");
    assert_eq!(summary2.total_records, 4);
    assert_eq!(summary2.unique_pubkeys, 3);
    let mut names: Vec<String> = std::fs::read_dir(&out_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec![
            "shard_00.meta.json".to_string(),
            "shard_00.parquet".to_string(),
            "shard_01.meta.json".to_string(),
            "shard_01.parquet".to_string(),
        ]
    );
    let all2 = collect_all_records(&out_dir, 2);
    assert_eq!(all2.len(), 4);
    for r in &all2 {
        assert_eq!(r.shard, shard_for_pubkey(&r.pubkey, 2));
    }
    let mut meta_total = 0;
    for shard in 0..2 {
        meta_total += read_meta(&out_dir, shard).record_count;
    }
    assert_eq!(meta_total, 4);
}

#[test]
fn scan_rpc_validates_tip_range_and_supports_allow_partial() {
    let fixture = build_fixture();
    let (url, _mock) = start_mock(fixture.chain);
    let tmp = tempfile::tempdir().unwrap();
    let out_dir = tmp.path().join("parquet");
    let opts = RpcOptions {
        url,
        user: None,
        pass: None,
        timeout_secs: 10,
        max_attempts: 2,
        retry_base_delay_ms: 1,
    };
    let base = ScanConfig {
        start_height: 100,
        end_height: 105, // above the mock tip of 102
        shards: 2,
        out_dir: out_dir.clone(),
        chunk_blocks: 1000,
        threads: 2,
    };
    let err = scan_rpc(opts.clone(), base.clone(), false).expect_err("tip too low must fail");
    let msg = format!("{err:#}");
    assert!(msg.contains("node tip"), "unexpected error: {msg}");

    let summary = scan_rpc(opts.clone(), base.clone(), true).expect("allow_partial succeeds");
    assert_eq!(summary.start_height, 100);
    assert_eq!(summary.end_height, 102);
    assert_eq!(summary.blocks_scanned, 3);
    assert_eq!(summary.total_records, 4);

    // start_height above tip fails cleanly.
    let mut above = base.clone();
    above.start_height = 200;
    above.end_height = 300;
    let err = scan_rpc(opts, above, true).expect_err("empty range must fail");
    assert!(format!("{err:#}").contains("nothing to scan"));

    // Bad shard count / range are rejected before any RPC work.
    let mut bad = base.clone();
    bad.shards = 0;
    assert!(scan_rpc(RpcOptions::default(), bad, false).is_err());
}

#[test]
fn scan_rpc_includes_the_maximum_height() {
    let heights = [u32::MAX - 1, u32::MAX];
    let mut chain = MockChain {
        chain: "regtest".into(),
        tip: u32::MAX,
        blocks_by_hash: HashMap::new(),
        hash_by_height: HashMap::new(),
        fail_getblock: AtomicUsize::new(0),
        requests: AtomicUsize::new(0),
    };
    for height in heights {
        let block = block_to_verbose_json(height, 0, &[]);
        let hash = block["hash"].as_str().unwrap().to_owned();
        chain.hash_by_height.insert(u64::from(height), hash.clone());
        chain.blocks_by_hash.insert(hash, block);
    }
    let (url, mock) = start_mock(chain);
    let tmp = tempfile::tempdir().unwrap();
    let opts = RpcOptions {
        url,
        ..RpcOptions::default()
    };
    let cfg = ScanConfig {
        start_height: heights[0],
        end_height: heights[1],
        shards: 1,
        out_dir: tmp.path().join("parquet"),
        chunk_blocks: 2,
        threads: 2,
    };
    let summary = scan_rpc(opts, cfg, false).unwrap();
    assert_eq!(summary.blocks_scanned, 2);
    assert_eq!(mock.requests.load(Ordering::SeqCst), 5);
}

#[test]
fn scan_rpc_retries_transient_getblock_errors() {
    let mut fixture = build_fixture();
    // Two transient failures, then success (max_attempts = 5).
    fixture.chain.fail_getblock = AtomicUsize::new(2);
    let (url, mock) = start_mock(fixture.chain);
    let tmp = tempfile::tempdir().unwrap();
    let opts = RpcOptions {
        url,
        user: None,
        pass: None,
        timeout_secs: 10,
        max_attempts: 5,
        retry_base_delay_ms: 1,
    };
    let cfg = ScanConfig {
        start_height: 101,
        end_height: 101,
        shards: 3,
        out_dir: tmp.path().join("parquet"),
        chunk_blocks: 10,
        threads: 1,
    };
    let summary = scan_rpc(opts, cfg, false).expect("retry should recover");
    assert_eq!(summary.total_records, 2);
    assert_eq!(summary.stats.invalid_signatures, 0);
    assert_eq!(summary.stats.script_path, 0);
    assert_eq!(mock.fail_getblock.load(Ordering::SeqCst), 0);
    // 1 getblockchaininfo + 1 getblockhash + (2 failed + 1 ok) getblock = 5
    assert_eq!(mock.requests.load(Ordering::SeqCst), 5);
}
