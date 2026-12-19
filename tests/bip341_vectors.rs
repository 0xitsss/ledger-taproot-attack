//! Official BIP341 wallet test vectors.
//!
//! Source: https://github.com/bitcoin/bips/blob/master/bip-0341/wallet-test-vectors.json
//! The checked-in fixture is byte-for-byte identical to the upstream file.

use bitcoin::consensus::encode::deserialize;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut};
use serde_json::Value;

use taproot_audit::extract::{compute_keypath_sighash, parse_p2tr_pubkey, verify_bip340};

fn hex_bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("hex string")).expect("valid hex")
}

#[test]
fn bip341_keypath_sighashes_and_signatures_match_official_vectors() {
    let vectors: Value =
        serde_json::from_str(include_str!("fixtures/wallet-test-vectors.json")).unwrap();
    let cases = vectors["keyPathSpending"]
        .as_array()
        .expect("keyPathSpending array");
    let secp = Secp256k1::verification_only();
    let mut checked = 0usize;

    for case in cases {
        let tx: Transaction =
            deserialize(&hex_bytes(&case["given"]["rawUnsignedTx"])).expect("rawUnsignedTx");
        let prevouts: Vec<TxOut> = case["given"]["utxosSpent"]
            .as_array()
            .expect("utxosSpent")
            .iter()
            .map(|utxo| TxOut {
                value: Amount::from_sat(utxo["amountSats"].as_u64().expect("amountSats")),
                script_pubkey: ScriptBuf::from_bytes(hex_bytes(&utxo["scriptPubKey"])),
            })
            .collect();

        for spend in case["inputSpending"].as_array().expect("inputSpending") {
            let input_index = spend["given"]["txinIndex"].as_u64().unwrap() as usize;
            let hash_type = spend["given"]["hashType"].as_u64().unwrap() as u8;
            let expected = spend["intermediary"]["sigHash"].as_str().expect("sigHash");

            let got = compute_keypath_sighash(&tx, &prevouts, input_index, hash_type, None)
                .unwrap_or_else(|e| {
                    panic!(
                        "sighash computation failed for txin {input_index}, hashType {hash_type:#04x}: {e:#}"
                    )
                });
            assert_eq!(
                hex::encode(got),
                expected,
                "BIP341 sighash mismatch for txin {input_index}, hashType {hash_type:#04x}"
            );

            let witness = hex_bytes(&spend["expected"]["witness"][0]);
            assert!(
                witness.len() == 64 || witness.len() == 65,
                "unexpected witness signature length {}",
                witness.len()
            );
            let sig: [u8; 64] = witness[..64].try_into().unwrap();
            let pubkey = parse_p2tr_pubkey(prevouts[input_index].script_pubkey.as_bytes())
                .unwrap_or_else(|| panic!("txin {input_index} prevout is not P2TR"));
            assert!(
                verify_bip340(&secp, &pubkey, &sig, &got),
                "BIP340 verification failed for txin {input_index}, hashType {hash_type:#04x}"
            );
            checked += 1;
        }
    }

    assert_eq!(
        checked, 7,
        "expected to check all seven key-path input vectors (hash types 0x00..=0x03, 0x81..=0x83)"
    );
}
