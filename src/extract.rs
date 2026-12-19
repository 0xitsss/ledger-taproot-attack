//! BIP341 sighash and BIP340 verification primitives, plus P2TR witness
//! classification and record extraction.

use crate::model::{shard_for_pubkey, Record};
use anyhow::{anyhow, bail, Context, Result};
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::schnorr::Signature as SchnorrSignature;
use bitcoin::secp256k1::{Message, Secp256k1, VerifyOnly, XOnlyPublicKey};
use bitcoin::sighash::{Annex, Prevouts, SighashCache, TapSighashType};
use bitcoin::{Transaction, TxIn, TxOut, Txid};
use log::{debug, warn};

/// Parse a `witness_v1_taproot` scriptPubKey (`OP_1 PUSH32 <x-only key>`)
/// and return the 32-byte x-only output key.
pub fn parse_p2tr_pubkey(script: &[u8]) -> Option<[u8; 32]> {
    if script.len() != 34 || script[0] != 0x51 || script[1] != 0x20 {
        return None;
    }
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(&script[2..]);
    Some(pubkey)
}

/// Compute the BIP341 key-path sighash (the tagged hash `TapSighash`).
///
/// `sighash_type` is the raw witness byte (or `0x00` when the signature is 64
/// bytes). `annex` must include its `0x50` prefix, as in the witness.
pub fn compute_keypath_sighash(
    tx: &Transaction,
    prevouts: &[TxOut],
    input_index: usize,
    sighash_type: u8,
    annex: Option<&[u8]>,
) -> Result<[u8; 32]> {
    keypath_sighash(
        &mut SighashCache::new(tx),
        prevouts,
        input_index,
        sighash_type,
        annex,
    )
}

fn keypath_sighash(
    cache: &mut SighashCache<&Transaction>,
    prevouts: &[TxOut],
    input_index: usize,
    sighash_type: u8,
    annex: Option<&[u8]>,
) -> Result<[u8; 32]> {
    let tx = cache.transaction();
    if input_index >= tx.input.len() {
        bail!(
            "input index {} out of range for transaction with {} inputs",
            input_index,
            tx.input.len()
        );
    }
    if prevouts.len() != tx.input.len() {
        bail!(
            "prevout count {} does not match input count {}",
            prevouts.len(),
            tx.input.len()
        );
    }
    let sighash_type = TapSighashType::from_consensus_u8(sighash_type)
        .map_err(|e| anyhow!("invalid taproot sighash type: {e}"))?;
    let annex = match annex {
        Some(bytes) => Some(Annex::new(bytes).map_err(|e| anyhow!("invalid annex: {e}"))?),
        None => None,
    };
    let prevouts = Prevouts::All(prevouts);
    let hash = cache
        .taproot_signature_hash(input_index, &prevouts, annex, None, sighash_type)
        .with_context(|| {
            format!(
                "BIP341 sighash failed for input {input_index} with sighash type {sighash_type:?}"
            )
        })?;
    Ok(hash.to_byte_array())
}

/// Verify a BIP340 signature against an x-only public key and a 32-byte
/// message digest (the BIP341 sighash).
pub fn verify_bip340(
    secp: &Secp256k1<VerifyOnly>,
    pubkey: &[u8; 32],
    sig: &[u8; 64],
    sighash: &[u8; 32],
) -> bool {
    let Ok(pk) = XOnlyPublicKey::from_slice(pubkey) else {
        return false;
    };
    verify_bip340_with_key(secp, &pk, sig, sighash)
}

pub(crate) fn verify_bip340_with_key(
    secp: &Secp256k1<VerifyOnly>,
    pubkey: &XOnlyPublicKey,
    sig: &[u8; 64],
    sighash: &[u8; 32],
) -> bool {
    let Ok(signature) = SchnorrSignature::from_slice(sig) else {
        return false;
    };
    let msg = Message::from_digest(*sighash);
    secp.verify_schnorr(&signature, &msg, pubkey).is_ok()
}

/// How a Taproot input's witness should be interpreted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessKind {
    /// Key-path spend with a 64- or 65-byte signature (no annex).
    KeyPath,
    /// Key-path spend with an annex (`[signature, annex]`).
    KeyPathWithAnnex,
    /// Script-path spend (two or more stack elements after annex removal).
    ScriptPath,
    /// Empty witness.
    Empty,
}

/// Classification of a witness stack following BIP341 annex rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WitnessShape<'a> {
    pub kind: WitnessKind,
    /// The single key-path signature element (present for key-path kinds).
    pub signature: Option<&'a [u8]>,
    /// The annex including its `0x50` prefix, if any.
    pub annex: Option<&'a [u8]>,
}

/// Classify a witness stack.
///
/// BIP341: if there are at least two elements and the last one starts with
/// `0x50`, it is the annex. Of the remaining elements, exactly one means
/// key-path spending and two or more mean script-path spending.
///
/// Note: the task wording defines `is_keypath` as true when the witness has
/// exactly one element and false when it has more than one. Annex-bearing
/// key-path spends (`[sig, annex]`) have two witness elements but are
/// semantically still key-path spends, so they are classified as
/// `KeyPathWithAnnex` and recorded with `is_keypath = true`.
pub fn classify_witness<'a>(witness: &[&'a [u8]]) -> WitnessShape<'a> {
    classify_witness_elements(
        witness.len(),
        witness.first().copied(),
        witness.last().copied(),
    )
}

fn classify_witness_elements<'a>(
    len: usize,
    first: Option<&'a [u8]>,
    last: Option<&'a [u8]>,
) -> WitnessShape<'a> {
    let annex = last.filter(|element| len >= 2 && element.first() == Some(&0x50));
    match len - usize::from(annex.is_some()) {
        0 => WitnessShape {
            kind: WitnessKind::Empty,
            signature: None,
            annex,
        },
        1 => WitnessShape {
            kind: if annex.is_some() {
                WitnessKind::KeyPathWithAnnex
            } else {
                WitnessKind::KeyPath
            },
            signature: first,
            annex,
        },
        _ => WitnessShape {
            kind: WitnessKind::ScriptPath,
            signature: None,
            annex,
        },
    }
}

/// A parsed key-path signature: first 64 bytes plus the raw sighash type byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedSignature {
    pub sig: [u8; 64],
    pub sighash_type: u8,
}

/// Parse a key-path witness signature element.
///
/// * 64 bytes -> `sighash_type = 0x00` (BIP341 default / SIGHASH_DEFAULT).
/// * 65 bytes -> `sighash_type = last byte`; must be a valid TapSighashType.
/// * Anything else is malformed.
pub fn parse_keypath_signature(bytes: &[u8]) -> Result<ParsedSignature> {
    let sighash_type = match bytes.len() {
        64 => 0x00,
        65 => {
            let ty = bytes[64];
            TapSighashType::from_consensus_u8(ty)
                .map_err(|_| anyhow!("invalid taproot sighash type {ty:#04x}"))?;
            ty
        }
        n => bail!("unexpected key-path signature length {n} (expected 64 or 65)"),
    };
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&bytes[..64]);
    Ok(ParsedSignature { sig, sighash_type })
}

/// Outcome of examining one transaction input that spends a P2TR prevout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputOutcome {
    /// A valid key-path signature that passed BIP340 verification.
    Valid {
        pubkey: [u8; 32],
        sig: [u8; 64],
        sighash_e: [u8; 32],
        sighash_type: u8,
        is_keypath: bool,
    },
    /// The input spends a P2TR prevout but is not a verifiable key-path spend.
    Rejected(RejectReason),
}

/// Why a P2TR-spending input did not produce a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RejectReason {
    EmptyWitness,
    ScriptPath,
    MalformedSignature(String),
    Sighash(String),
    InvalidSignature,
}

/// Extract and verify the key-path signature of a single P2TR-spending input.
///
/// Returns `Ok(None)` when the prevout is not P2TR. `prevouts` must align with
/// `tx.input` by index.
pub fn extract_p2tr_input(
    secp: &Secp256k1<VerifyOnly>,
    tx: &Transaction,
    prevouts: &[TxOut],
    input_index: usize,
) -> Result<Option<InputOutcome>> {
    extract_input(
        &mut SighashCache::new(tx),
        secp,
        prevouts,
        input_index,
        tx.input.get(input_index),
    )
}

fn extract_input(
    cache: &mut SighashCache<&Transaction>,
    secp: &Secp256k1<VerifyOnly>,
    prevouts: &[TxOut],
    input_index: usize,
    input: Option<&TxIn>,
) -> Result<Option<InputOutcome>> {
    let prevout = prevouts
        .get(input_index)
        .with_context(|| format!("missing prevout for input {input_index}"))?;
    let Some(pubkey) = parse_p2tr_pubkey(prevout.script_pubkey.as_bytes()) else {
        return Ok(None);
    };
    let input = input.with_context(|| format!("missing input {input_index}"))?;
    let witness = &input.witness;
    let shape = classify_witness_elements(witness.len(), witness.nth(0), witness.last());
    let (sig_bytes, annex) = match shape.kind {
        WitnessKind::Empty => return Ok(Some(InputOutcome::Rejected(RejectReason::EmptyWitness))),
        WitnessKind::ScriptPath => {
            return Ok(Some(InputOutcome::Rejected(RejectReason::ScriptPath)))
        }
        WitnessKind::KeyPath | WitnessKind::KeyPathWithAnnex => (
            shape.signature.expect("key-path signature present"),
            shape.annex,
        ),
    };
    let parsed = match parse_keypath_signature(sig_bytes) {
        Ok(p) => p,
        Err(e) => {
            return Ok(Some(InputOutcome::Rejected(
                RejectReason::MalformedSignature(format!("{e:#}")),
            )))
        }
    };
    let sighash = match keypath_sighash(cache, prevouts, input_index, parsed.sighash_type, annex) {
        Ok(h) => h,
        Err(e) => {
            return Ok(Some(InputOutcome::Rejected(RejectReason::Sighash(
                format!("{e:#}"),
            ))))
        }
    };
    if !verify_bip340(secp, &pubkey, &parsed.sig, &sighash) {
        return Ok(Some(InputOutcome::Rejected(RejectReason::InvalidSignature)));
    }
    Ok(Some(InputOutcome::Valid {
        pubkey,
        sig: parsed.sig,
        sighash_e: sighash,
        sighash_type: parsed.sighash_type,
        is_keypath: true,
    }))
}

/// Aggregate counters for a scan. Invalid and script-path inputs are counted
/// here (and invalid ones logged) instead of being written to shards.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtractStats {
    /// Non-coinbase transactions examined.
    pub txs: u64,
    /// Total non-coinbase inputs examined.
    pub inputs: u64,
    /// Inputs whose prevout scriptPubKey is P2TR.
    pub p2tr_inputs: u64,
    /// Verified key-path records produced.
    pub records: u64,
    /// P2TR inputs skipped because they are script-path spends.
    pub script_path: u64,
    /// P2TR inputs whose signature failed BIP340 verification (or whose
    /// sighash could not be computed).
    pub invalid_signatures: u64,
    /// P2TR inputs with an empty or malformed key-path signature.
    pub malformed: u64,
}

impl ExtractStats {
    /// P2TR inputs that did not yield a record and are not script-path spends
    /// (i.e. `invalid_signatures + malformed`).
    pub fn rejected(&self) -> u64 {
        self.invalid_signatures + self.malformed
    }

    pub fn merge(&mut self, other: &ExtractStats) {
        self.txs += other.txs;
        self.inputs += other.inputs;
        self.p2tr_inputs += other.p2tr_inputs;
        self.records += other.records;
        self.script_path += other.script_path;
        self.invalid_signatures += other.invalid_signatures;
        self.malformed += other.malformed;
    }
}

/// Extract and verify all key-path records from one non-coinbase transaction.
///
/// `prevouts` must align with `tx.input` by index. P2TR script-path spends are
/// skipped and counted; malformed or non-verifying signatures are logged at
/// `warn` and counted, never emitted as records.
pub fn extract_transaction(
    secp: &Secp256k1<VerifyOnly>,
    tx: &Transaction,
    prevouts: &[TxOut],
    height: u32,
    block_time: i64,
    shards: u16,
) -> Result<(Vec<Record>, ExtractStats)> {
    if tx.input.len() != prevouts.len() {
        bail!(
            "prevout count {} does not match input count {}",
            prevouts.len(),
            tx.input.len()
        );
    }
    let mut cache = SighashCache::new(tx);
    let mut txid = None;
    let mut records = Vec::new();
    let mut stats = ExtractStats {
        txs: 1,
        inputs: tx.input.len() as u64,
        ..ExtractStats::default()
    };

    for (input_index, input) in tx.input.iter().enumerate() {
        let Some(outcome) = extract_input(&mut cache, secp, prevouts, input_index, Some(input))?
        else {
            continue;
        };
        stats.p2tr_inputs += 1;
        let txid = txid.get_or_insert_with(|| tx.compute_txid());
        match outcome {
            InputOutcome::Valid {
                pubkey,
                sig,
                sighash_e,
                sighash_type,
                is_keypath,
            } => {
                let shard = shard_for_pubkey(&pubkey, shards);
                records.push(Record {
                    pubkey,
                    sig,
                    sighash_e,
                    sighash_type,
                    txid: txid.to_byte_array(),
                    input_index: input_index as u32,
                    height,
                    block_time,
                    is_keypath,
                    shard,
                });
                stats.records += 1;
            }
            InputOutcome::Rejected(reason) => match reason {
                RejectReason::ScriptPath => {
                    stats.script_path += 1;
                    debug!(
                        target: "taproot_audit::invalid",
                        "script-path spend skipped: txid={txid} input={input_index} height={height}"
                    );
                }
                RejectReason::InvalidSignature => {
                    stats.invalid_signatures += 1;
                    warn!(
                        target: "taproot_audit::invalid",
                        "invalid BIP340 signature: txid={txid} input={input_index} height={height} reason=verification failed"
                    );
                }
                RejectReason::EmptyWitness => {
                    stats.malformed += 1;
                    warn!(
                        target: "taproot_audit::invalid",
                        "invalid P2TR input: txid={txid} input={input_index} height={height} reason=empty witness"
                    );
                }
                RejectReason::MalformedSignature(msg) => {
                    stats.malformed += 1;
                    warn!(
                        target: "taproot_audit::invalid",
                        "invalid P2TR input: txid={txid} input={input_index} height={height} reason=malformed signature ({msg})"
                    );
                }
                RejectReason::Sighash(msg) => {
                    stats.invalid_signatures += 1;
                    warn!(
                        target: "taproot_audit::invalid",
                        "invalid P2TR input: txid={txid} input={input_index} height={height} reason=sighash error ({msg})"
                    );
                }
            },
        }
    }
    Ok((records, stats))
}

/// Helper for callers that have a txid in internal byte order and want the
/// conventional reversed-hex form for logs.
pub fn txid_display(txid: &[u8; 32]) -> String {
    Txid::from_byte_array(*txid).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_p2tr_accepts_only_op1_push32() {
        let mut script = vec![0x51, 0x20];
        script.extend_from_slice(&[0xab; 32]);
        assert_eq!(parse_p2tr_pubkey(&script), Some([0xab; 32]));

        // P2WPKH is not P2TR.
        assert_eq!(parse_p2tr_pubkey(&[0x00, 0x14]), None);
        // Wrong length.
        assert_eq!(parse_p2tr_pubkey(&script[..33]), None);
        let mut long = script.clone();
        long.push(0);
        assert_eq!(parse_p2tr_pubkey(&long), None);
        // Wrong opcode / push length.
        let mut wrong_op = script.clone();
        wrong_op[0] = 0x52;
        assert_eq!(parse_p2tr_pubkey(&wrong_op), None);
        let mut wrong_push = script.clone();
        wrong_push[1] = 0x1f;
        assert_eq!(parse_p2tr_pubkey(&wrong_push), None);
    }

    #[test]
    fn witness_classification_follows_bip341_annex_rules() {
        let sig = [1u8; 64];
        let annex = [0x50, 9, 9];

        let shape = classify_witness(&[&sig]);
        assert_eq!(shape.kind, WitnessKind::KeyPath);
        assert_eq!(shape.signature, Some(&sig[..]));
        assert_eq!(shape.annex, None);

        // [sig, annex] is a key-path spend with annex.
        let shape = classify_witness(&[&sig, &annex]);
        assert_eq!(shape.kind, WitnessKind::KeyPathWithAnnex);
        assert_eq!(shape.signature, Some(&sig[..]));
        assert_eq!(shape.annex, Some(&annex[..]));

        // A lone element starting with 0x50 is NOT an annex (BIP341 requires
        // at least two witness elements for annex recognition).
        let shape = classify_witness(&[&annex]);
        assert_eq!(shape.kind, WitnessKind::KeyPath);
        assert_eq!(shape.signature, Some(&annex[..]));
        assert_eq!(shape.annex, None);

        // Two non-annex elements: script path.
        let shape = classify_witness(&[&sig, &sig]);
        assert_eq!(shape.kind, WitnessKind::ScriptPath);
        assert_eq!(shape.signature, None);

        // Script path with annex: annex removed, remaining 2 elements.
        let script = [0x51u8, 0x20];
        let shape = classify_witness(&[&sig, &script, &annex]);
        assert_eq!(shape.kind, WitnessKind::ScriptPath);
        assert_eq!(shape.signature, None);
        assert_eq!(shape.annex, Some(&annex[..]));

        // Empty witness.
        let shape = classify_witness(&[]);
        assert_eq!(shape.kind, WitnessKind::Empty);
    }

    #[test]
    fn signature_parsing_distinguishes_64_and_65_bytes() {
        let sig64 = [7u8; 64];
        let parsed = parse_keypath_signature(&sig64).unwrap();
        assert_eq!(parsed.sig, sig64);
        assert_eq!(parsed.sighash_type, 0x00);

        let mut sig65 = [0u8; 65];
        sig65[..64].copy_from_slice(&sig64);
        sig65[64] = 0x81;
        let parsed = parse_keypath_signature(&sig65).unwrap();
        assert_eq!(parsed.sig, sig64);
        assert_eq!(parsed.sighash_type, 0x81);

        // Invalid sighash byte.
        let mut bad = sig65;
        bad[64] = 0x04;
        assert!(parse_keypath_signature(&bad).is_err());

        // Wrong lengths.
        assert!(parse_keypath_signature(&sig64[..63]).is_err());
        assert!(parse_keypath_signature(&[]).is_err());
        let sig66 = [0u8; 66];
        assert!(parse_keypath_signature(&sig66).is_err());
    }
}
