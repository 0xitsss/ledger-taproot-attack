//! Extraction-level tests: official BIP341 vectors pushed through
//! `extract_transaction`, plus synthetic annex / script-path / tampering cases.

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::deserialize;
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use serde_json::Value;

use taproot_audit::extract::{
    compute_keypath_sighash, extract_transaction, parse_p2tr_pubkey, ExtractStats,
};
use taproot_audit::model::shard_for_pubkey;

fn hex_bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("hex string")).expect("valid hex")
}

fn p2tr_script(pubkey: &[u8; 32]) -> ScriptBuf {
    let mut bytes = vec![0x51, 0x20];
    bytes.extend_from_slice(pubkey);
    ScriptBuf::from_bytes(bytes)
}

fn single_input_tx(witness: Witness) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([0x11; 32]),
                vout: 3,
            },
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

#[test]
fn official_vectors_produce_seven_verified_records() {
    let vectors: Value =
        serde_json::from_str(include_str!("fixtures/wallet-test-vectors.json")).unwrap();
    let case = &vectors["keyPathSpending"][0];
    let mut tx: Transaction =
        deserialize(&hex_bytes(&case["given"]["rawUnsignedTx"])).expect("rawUnsignedTx");
    let prevouts: Vec<TxOut> = case["given"]["utxosSpent"]
        .as_array()
        .unwrap()
        .iter()
        .map(|utxo| TxOut {
            value: Amount::from_sat(utxo["amountSats"].as_u64().unwrap()),
            script_pubkey: ScriptBuf::from_bytes(hex_bytes(&utxo["scriptPubKey"])),
        })
        .collect();

    let mut expected = Vec::new();
    for spend in case["inputSpending"].as_array().unwrap() {
        let txin = spend["given"]["txinIndex"].as_u64().unwrap() as usize;
        let hash_type = spend["given"]["hashType"].as_u64().unwrap() as u8;
        let elements: Vec<Vec<u8>> = spend["expected"]["witness"]
            .as_array()
            .unwrap()
            .iter()
            .map(hex_bytes)
            .collect();
        tx.input[txin].witness = Witness::from_slice(&elements);
        expected.push((
            txin,
            hash_type,
            hex_bytes(&spend["intermediary"]["sigHash"]),
        ));
    }
    expected.sort_by_key(|(txin, _, _)| *txin);

    let secp = Secp256k1::verification_only();
    let height = 709_632u32;
    let block_time = 1_700_000_000i64;
    let shards = 20u16;
    let (records, stats) =
        extract_transaction(&secp, &tx, &prevouts, height, block_time, shards).unwrap();

    assert_eq!(
        stats,
        ExtractStats {
            txs: 1,
            inputs: 9,
            p2tr_inputs: 7,
            records: 7,
            script_path: 0,
            invalid_signatures: 0,
            malformed: 0,
        }
    );
    assert_eq!(records.len(), 7);
    let txid_bytes = tx.compute_txid().to_byte_array();
    let mut sorted = records.clone();
    sorted.sort_by_key(|r| r.input_index);
    for (record, (txin, hash_type, sighash)) in sorted.iter().zip(expected.iter()) {
        assert_eq!(record.input_index, *txin as u32);
        assert_eq!(record.height, height);
        assert_eq!(record.block_time, block_time);
        assert_eq!(record.txid, txid_bytes);
        assert_eq!(record.sighash_type, *hash_type);
        assert_eq!(record.sighash_e.as_slice(), sighash.as_slice());
        assert!(record.is_keypath);
        let pubkey = parse_p2tr_pubkey(prevouts[*txin].script_pubkey.as_bytes()).unwrap();
        assert_eq!(record.pubkey, pubkey);
        assert_eq!(record.shard, shard_for_pubkey(&pubkey, shards));
    }

    // Tampering with one signature must reject that input only.
    let mut tampered = tx.clone();
    let mut elements: Vec<Vec<u8>> = Vec::new();
    let spend4 = case["inputSpending"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["given"]["txinIndex"].as_u64() == Some(4))
        .unwrap();
    for element in spend4["expected"]["witness"].as_array().unwrap() {
        elements.push(hex_bytes(element));
    }
    elements[0][10] ^= 0x01;
    tampered.input[4].witness = Witness::from_slice(&elements);
    let (records, stats) =
        extract_transaction(&secp, &tampered, &prevouts, height, block_time, shards).unwrap();
    assert_eq!(records.len(), 6);
    assert_eq!(stats.invalid_signatures, 1);
    assert_eq!(stats.records, 6);
    assert!(records.iter().all(|r| r.input_index != 4));
}

#[test]
fn annex_keypath_and_explicit_sighash_verify_and_match_sighash() {
    let secp = Secp256k1::new();
    let keypair = Keypair::from_seckey_slice(&secp, &[0x42; 32]).unwrap();
    let (xonly, _) = keypair.x_only_public_key();
    let pubkey = xonly.serialize();
    let prevout = TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: p2tr_script(&pubkey),
    };
    let prevouts = vec![prevout.clone()];
    let verify_secp = Secp256k1::verification_only();

    // [signature, annex] is a key-path spend with annex.
    let unsigned = single_input_tx(Witness::new());
    let annex = vec![0x50, 0xaa, 0xbb, 0xcc];
    let sighash = compute_keypath_sighash(&unsigned, &prevouts, 0, 0x00, Some(&annex)).unwrap();
    let sig = secp
        .sign_schnorr_no_aux_rand(&Message::from_digest(sighash), &keypair)
        .serialize();
    let mut tx = single_input_tx(Witness::from_slice(&[sig.to_vec(), annex.clone()]));
    // Signature commits to outputs, so it stays valid as long as outputs match
    // the unsigned transaction used for the sighash (they do).
    tx.input[0].witness = Witness::from_slice(&[sig.to_vec(), annex.clone()]);
    let (records, stats) =
        extract_transaction(&verify_secp, &tx, &prevouts, 800_000, 1_700_000_000, 20).unwrap();
    assert_eq!(stats.records, 1);
    assert_eq!(stats.invalid_signatures, 0);
    assert_eq!(stats.malformed, 0);
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert!(record.is_keypath);
    assert_eq!(record.pubkey, pubkey);
    assert_eq!(record.sig, sig);
    assert_eq!(record.sighash_type, 0x00);
    assert_eq!(record.sighash_e, sighash);

    // 65-byte signature with explicit SIGHASH_ALL (0x01).
    let sighash_all = compute_keypath_sighash(&unsigned, &prevouts, 0, 0x01, None).unwrap();
    let sig_all = secp
        .sign_schnorr_no_aux_rand(&Message::from_digest(sighash_all), &keypair)
        .serialize();
    let mut sig65 = sig_all.to_vec();
    sig65.push(0x01);
    let tx_all = single_input_tx(Witness::from_slice(&[sig65]));
    let (records, stats) =
        extract_transaction(&verify_secp, &tx_all, &prevouts, 800_001, 1_700_000_001, 20).unwrap();
    assert_eq!(stats.records, 1);
    assert_eq!(records[0].sighash_type, 0x01);
    assert_eq!(records[0].sighash_e, sighash_all);

    // Same signature without the trailing sighash byte must FAIL: a 64-byte
    // signature commits to SIGHASH_DEFAULT (0x00), not SIGHASH_ALL.
    let tx_wrong_type = single_input_tx(Witness::from_slice(&[sig_all.to_vec()]));
    let (records, stats) = extract_transaction(
        &verify_secp,
        &tx_wrong_type,
        &prevouts,
        800_002,
        1_700_000_002,
        20,
    )
    .unwrap();
    assert!(records.is_empty());
    assert_eq!(stats.invalid_signatures, 1);
}

#[test]
fn script_path_and_malformed_inputs_are_counted_not_recorded() {
    let secp = Secp256k1::new();
    let keypair = Keypair::from_seckey_slice(&secp, &[0x42; 32]).unwrap();
    let (xonly, _) = keypair.x_only_public_key();
    let prevout = TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: p2tr_script(&xonly.serialize()),
    };
    let prevouts = vec![prevout];
    let verify_secp = Secp256k1::verification_only();

    // Script-path spend: [some data, leaf script] -> 2 stack elements, no annex.
    let tx_script = single_input_tx(Witness::from_slice(&[vec![1u8; 64], vec![0x51, 0x20]]));
    let (records, stats) =
        extract_transaction(&verify_secp, &tx_script, &prevouts, 1, 2, 20).unwrap();
    assert!(records.is_empty());
    assert_eq!(stats.p2tr_inputs, 1);
    assert_eq!(stats.script_path, 1);
    assert_eq!(stats.invalid_signatures, 0);
    assert_eq!(stats.malformed, 0);

    // Empty witness on a P2TR input.
    let tx_empty = single_input_tx(Witness::new());
    let (records, stats) =
        extract_transaction(&verify_secp, &tx_empty, &prevouts, 1, 2, 20).unwrap();
    assert!(records.is_empty());
    assert_eq!(stats.malformed, 1);

    // Signature with wrong length (63 bytes).
    let tx_short = single_input_tx(Witness::from_slice(&[vec![0u8; 63]]));
    let (records, stats) =
        extract_transaction(&verify_secp, &tx_short, &prevouts, 1, 2, 20).unwrap();
    assert!(records.is_empty());
    assert_eq!(stats.malformed, 1);

    // Signature with invalid sighash type byte.
    let mut bad_type = vec![0u8; 64];
    bad_type.push(0x7f);
    let tx_bad_type = single_input_tx(Witness::from_slice(&[bad_type]));
    let (records, stats) =
        extract_transaction(&verify_secp, &tx_bad_type, &prevouts, 1, 2, 20).unwrap();
    assert!(records.is_empty());
    assert_eq!(stats.malformed, 1);
}
