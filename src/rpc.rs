//! Local bitcoind JSON-RPC access using `getblock <hash> 3`.
//!
//! Verbosity 3 returns, for every input of every transaction, the spent
//! prevout inline (`vin[].prevout.value` and `vin[].prevout.scriptPubKey.hex`).
//! That removes any dependency on `txindex` or a separate UTXO index: all the
//! data needed for BIP341 sighashes arrives with the block itself. The only
//! per-height calls are `getblockhash` and `getblock`.

use crate::extract::{extract_transaction, ExtractStats};
use crate::model::Record;
use anyhow::{anyhow, bail, Context, Result};
use bitcoin::consensus::encode::deserialize;
use bitcoin::secp256k1::{Secp256k1, VerifyOnly};
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut};
use bitcoincore_rpc::jsonrpc::simple_http::Builder as HttpBuilder;
use bitcoincore_rpc::jsonrpc::Client as JsonRpcClient;
use bitcoincore_rpc::{Client, RpcApi};
use log::{info, warn};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;

/// Connection options for the local bitcoind.
#[derive(Clone, Debug)]
pub struct RpcOptions {
    pub url: String,
    pub user: Option<String>,
    pub pass: Option<String>,
    /// Per-request socket timeout in seconds. Large blocks at verbosity 3 can
    /// take a while to serialize on the node, so this is generous.
    pub timeout_secs: u64,
    /// Total attempts per RPC call (1 = no retries).
    pub max_attempts: u32,
    /// Base delay for exponential backoff.
    pub retry_base_delay_ms: u64,
}

impl Default for RpcOptions {
    fn default() -> Self {
        Self {
            url: "http://127.0.0.1:8332".to_string(),
            user: None,
            pass: None,
            timeout_secs: 600,
            max_attempts: 6,
            retry_base_delay_ms: 250,
        }
    }
}

/// Build a JSON-RPC client with a configurable timeout. `bitcoincore_rpc::Client::new`
/// uses a 15 second timeout, which is too short for `getblock ... 3` on large blocks.
pub fn build_client(opts: &RpcOptions) -> Result<Client> {
    let mut builder = HttpBuilder::new()
        .url(&opts.url)
        .map_err(|e| anyhow!("invalid --bitcoind-url '{}': {e}", opts.url))?
        .timeout(Duration::from_secs(opts.timeout_secs.max(1)));
    if let Some(user) = &opts.user {
        builder = builder.auth(user.clone(), opts.pass.clone());
    }
    let jsonrpc = JsonRpcClient::with_transport(builder.build());
    Ok(Client::from_jsonrpc(jsonrpc))
}

fn is_retryable(err: &bitcoincore_rpc::Error) -> bool {
    use bitcoincore_rpc::jsonrpc::error::Error as J;
    use bitcoincore_rpc::Error as E;
    match err {
        E::JsonRpc(J::Transport(_))
        | E::JsonRpc(J::Json(_))
        | E::JsonRpc(J::NonceMismatch)
        | E::JsonRpc(J::VersionMismatch)
        | E::Io(_) => true,
        E::JsonRpc(J::Rpc(rpc)) => {
            let msg = rpc.message.to_ascii_lowercase();
            // Missing/pruned block data will not appear by retrying.
            if msg.contains("pruned") || msg.contains("not available") {
                return false;
            }
            // Invalid parameter, method-not-found and parse errors are fatal.
            !matches!(rpc.code, -8 | -32600 | -32601 | -32602)
        }
        _ => false,
    }
}

/// Call an RPC method, retrying transient failures with exponential backoff.
pub fn call_with_retry<T: for<'a> Deserialize<'a>>(
    client: &Client,
    method: &str,
    args: &[Value],
    opts: &RpcOptions,
) -> Result<T> {
    let max_attempts = opts.max_attempts.max(1);
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        match client.call::<T>(method, args) {
            Ok(value) => return Ok(value),
            Err(err) => {
                let retryable = is_retryable(&err);
                if !retryable || attempt >= max_attempts {
                    return Err(anyhow!(
                        "RPC {method} failed after {attempt} attempt(s): {err}"
                    ));
                }
                let exp = (attempt - 1).min(6);
                let delay_ms = opts
                    .retry_base_delay_ms
                    .saturating_mul(1u64 << exp)
                    .min(30_000);
                warn!(
                    "RPC {method} failed (attempt {attempt}/{max_attempts}): {err}; retrying in {delay_ms} ms"
                );
                std::thread::sleep(Duration::from_millis(delay_ms));
            }
        }
    }
}

/// Subset of `getblockchaininfo` needed for startup validation.
#[derive(Debug, Clone)]
pub struct ChainInfo {
    pub chain: String,
    pub blocks: u32,
    pub headers: u32,
    pub initial_block_download: bool,
    pub pruned: bool,
    pub prune_height: Option<u32>,
}

pub fn get_chain_info(client: &Client, opts: &RpcOptions) -> Result<ChainInfo> {
    let v: Value = call_with_retry(client, "getblockchaininfo", &[], opts)
        .context("getblockchaininfo failed (is bitcoind running at --bitcoind-url?)")?;
    let chain = v["chain"]
        .as_str()
        .context("getblockchaininfo: missing 'chain'")?
        .to_string();
    let blocks = u32::try_from(
        v["blocks"]
            .as_u64()
            .context("getblockchaininfo: missing 'blocks'")?,
    )
    .context("getblockchaininfo: 'blocks' out of range")?;
    let headers = u32::try_from(v["headers"].as_u64().unwrap_or(u64::from(blocks)))
        .context("getblockchaininfo: 'headers' out of range")?;
    let initial_block_download = v["initialblockdownload"].as_bool().unwrap_or(false);
    let pruned = v["pruned"].as_bool().unwrap_or(false);
    let prune_height = v["pruneheight"]
        .as_u64()
        .map(u32::try_from)
        .transpose()
        .context("getblockchaininfo: 'pruneheight' out of range")?;
    Ok(ChainInfo {
        chain,
        blocks,
        headers,
        initial_block_download,
        pruned,
        prune_height,
    })
}

/// Parse a decimal BTC amount exactly (no floating point) into satoshis.
///
/// Accepts up to 8 fractional digits (extra trailing zeros are tolerated) and
/// rejects signs, exponents and non-digits.
pub fn parse_btc_amount(s: &str) -> Result<u64> {
    let s = s.trim();
    if s.is_empty() {
        bail!("empty BTC amount");
    }
    if s.starts_with('-') {
        bail!("negative BTC amount '{s}'");
    }
    let s = s.strip_prefix('+').unwrap_or(s);
    if s.contains(['e', 'E']) {
        bail!("exponent notation not supported in BTC amount '{s}'");
    }
    let (int_part, frac_part) = match s.split_once('.') {
        Some((a, b)) => (a, b),
        None => (s, ""),
    };
    if int_part.is_empty() && frac_part.is_empty() {
        bail!("invalid BTC amount '{s}'");
    }
    if !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        bail!("invalid BTC amount '{s}'");
    }
    if frac_part.len() > 8 && frac_part.as_bytes()[8..].iter().any(|&b| b != b'0') {
        bail!("BTC amount '{s}' has more than 8 significant decimal places");
    }
    let whole: u64 = if int_part.is_empty() {
        0
    } else {
        int_part
            .parse::<u64>()
            .with_context(|| format!("BTC amount '{s}' whole part overflows"))?
    };
    let mut frac_digits = [0u8; 8];
    for (i, b) in frac_part.bytes().take(8).enumerate() {
        frac_digits[i] = b - b'0';
    }
    let frac = frac_digits
        .iter()
        .fold(0u64, |acc, &d| acc * 10 + u64::from(d));
    whole
        .checked_mul(100_000_000)
        .and_then(|v| v.checked_add(frac))
        .with_context(|| format!("BTC amount '{s}' overflows satoshis"))
}

fn amount_value_to_string(value: &Value) -> Result<String> {
    match value {
        Value::Number(n) => Ok(n.to_string()),
        Value::String(s) => Ok(s.clone()),
        other => bail!("unexpected prevout value JSON: {other}"),
    }
}

#[derive(Deserialize)]
struct VerboseBlock {
    #[serde(default)]
    hash: Option<String>,
    #[serde(default)]
    height: Option<u32>,
    time: u64,
    tx: Vec<VerboseTx>,
}

#[derive(Deserialize)]
struct VerboseTx {
    txid: String,
    hex: String,
    vin: Vec<VerboseVin>,
}

#[derive(Deserialize)]
struct VerboseVin {
    #[serde(default)]
    coinbase: Option<String>,
    #[serde(default)]
    txid: Option<String>,
    #[serde(default)]
    vout: Option<u32>,
    #[serde(default)]
    prevout: Option<VerbosePrevout>,
}

#[derive(Deserialize)]
struct VerbosePrevout {
    value: Value,
    #[serde(rename = "scriptPubKey")]
    script_pubkey: VerboseScriptPubKey,
}

#[derive(Deserialize)]
struct VerboseScriptPubKey {
    hex: String,
}

/// A non-coinbase transaction with all of its prevouts resolved.
#[derive(Debug, Clone)]
pub struct DecodedTx {
    pub tx: Transaction,
    pub prevouts: Vec<TxOut>,
}

/// Everything needed to extract records from one block, independent of RPC.
#[derive(Debug, Clone)]
pub struct DecodedBlock {
    pub height: u32,
    pub block_time: i64,
    pub txs: Vec<DecodedTx>,
}

/// Decode a `getblock <hash> 3` JSON result.
///
/// `expected_height` and `expected_hash` (when given) are validated against the
/// block JSON. Coinbase transactions are skipped; every other transaction's
/// prevouts must be present and consistent with the raw transaction hex.
pub fn decode_verbose_block(
    value: &Value,
    expected_height: u32,
    expected_hash: Option<&str>,
) -> Result<DecodedBlock> {
    let block =
        VerboseBlock::deserialize(value).context("unexpected getblock verbosity 3 shape")?;
    decode_block(block, expected_height, expected_hash)
}

fn decode_block(
    block: VerboseBlock,
    expected_height: u32,
    expected_hash: Option<&str>,
) -> Result<DecodedBlock> {
    if let Some(h) = block.height {
        if h != expected_height {
            bail!("getblock returned height {h}, expected {expected_height}");
        }
    }
    if let (Some(got), Some(want)) = (block.hash.as_deref(), expected_hash) {
        if !got.eq_ignore_ascii_case(want) {
            bail!("getblock returned hash {got}, expected {want}");
        }
    }
    let block_time = i64::try_from(block.time).context("block time out of i64 range")?;
    let mut txs = Vec::with_capacity(block.tx.len());
    for (tx_index, vtx) in block.tx.into_iter().enumerate() {
        // Verbosity 3 can omit prevouts, so identify coinbase explicitly.
        if tx_index == 0
            && matches!(vtx.vin.as_slice(), [vin] if vin.coinbase.is_some() && vin.prevout.is_none() && vin.txid.is_none() && vin.vout.is_none())
        {
            continue;
        }
        if vtx.vin.iter().any(|vin| vin.prevout.is_none()) {
            bail!(
                "tx {}: getblock verbosity 3 missing prevout for a non-coinbase input",
                vtx.txid
            );
        }
        let raw = hex::decode(&vtx.hex).with_context(|| format!("tx {}: invalid hex", vtx.txid))?;
        let tx: Transaction = deserialize(&raw)
            .with_context(|| format!("tx {}: consensus deserialization failed", vtx.txid))?;
        let computed_txid = tx.compute_txid();
        if computed_txid.to_string() != vtx.txid {
            bail!(
                "tx {}: raw hex decodes to txid {}, mismatch",
                vtx.txid,
                computed_txid
            );
        }
        if tx.input.len() != vtx.vin.len() {
            bail!(
                "tx {}: raw hex has {} inputs but vin has {}",
                vtx.txid,
                tx.input.len(),
                vtx.vin.len()
            );
        }
        let mut prevouts = Vec::with_capacity(tx.input.len());
        for (i, (vin, input)) in vtx.vin.iter().zip(tx.input.iter()).enumerate() {
            if let Some(txid_hex) = &vin.txid {
                if input.previous_output.txid.to_string() != *txid_hex {
                    bail!(
                        "tx {} input {i}: vin prevout txid {txid_hex} disagrees with raw tx {}",
                        vtx.txid,
                        input.previous_output.txid
                    );
                }
            }
            if let Some(vout) = vin.vout {
                if input.previous_output.vout != vout {
                    bail!(
                        "tx {} input {i}: vin vout {vout} disagrees with raw tx {}",
                        vtx.txid,
                        input.previous_output.vout
                    );
                }
            }
            let prevout = vin
                .prevout
                .as_ref()
                .expect("checked above that all prevouts are present");
            let amount_str = amount_value_to_string(&prevout.value)
                .with_context(|| format!("tx {} input {i}: prevout value", vtx.txid))?;
            let amount_sats = parse_btc_amount(&amount_str).with_context(|| {
                format!("tx {} input {i}: prevout amount '{amount_str}'", vtx.txid)
            })?;
            let script_bytes = hex::decode(&prevout.script_pubkey.hex)
                .with_context(|| format!("tx {} input {i}: prevout script hex", vtx.txid))?;
            prevouts.push(TxOut {
                value: Amount::from_sat(amount_sats),
                script_pubkey: ScriptBuf::from_bytes(script_bytes),
            });
        }
        txs.push(DecodedTx { tx, prevouts });
    }
    Ok(DecodedBlock {
        height: expected_height,
        block_time,
        txs,
    })
}

/// Result of extracting one block inside a worker.
pub struct BlockExtraction {
    pub height: u32,
    pub records: Vec<Record>,
    pub stats: ExtractStats,
}

/// Extract and verify all key-path records from a decoded block.
pub fn extract_decoded_block(
    secp: &Secp256k1<VerifyOnly>,
    block: &DecodedBlock,
    shards: u16,
) -> Result<BlockExtraction> {
    let mut records = Vec::new();
    let mut stats = ExtractStats::default();
    for decoded in &block.txs {
        let (tx_records, tx_stats) = extract_transaction(
            secp,
            &decoded.tx,
            &decoded.prevouts,
            block.height,
            block.block_time,
            shards,
        )
        .with_context(|| {
            format!(
                "extracting tx {} at height {}",
                decoded.tx.compute_txid(),
                block.height
            )
        })?;
        records.extend(tx_records);
        stats.merge(&tx_stats);
    }
    Ok(BlockExtraction {
        height: block.height,
        records,
        stats,
    })
}

/// Fetch, decode and extract one block by height via `getblockhash` +
/// `getblock <hash> 3`.
pub fn fetch_and_extract_block(
    client: &Client,
    opts: &RpcOptions,
    secp: &Secp256k1<VerifyOnly>,
    height: u32,
    shards: u16,
) -> Result<BlockExtraction> {
    let hash: String = call_with_retry(client, "getblockhash", &[json!(height)], opts)
        .with_context(|| format!("getblockhash({height})"))?;
    let block: VerboseBlock = call_with_retry(client, "getblock", &[json!(hash), json!(3)], opts)
        .with_context(|| format!("getblock({hash}, 3) at height {height}"))?;
    let decoded = decode_block(block, height, Some(&hash))
        .with_context(|| format!("decoding block at height {height} ({hash})"))?;
    extract_decoded_block(secp, &decoded, shards)
        .with_context(|| format!("extracting block at height {height} ({hash})"))
}

/// Log the startup chain summary and validate the requested range.
pub fn validate_chain_for_range(
    info: &ChainInfo,
    start_height: u32,
    end_height: u32,
    allow_partial: bool,
) -> Result<()> {
    info!(
        "bitcoind chain={} blocks={} headers={} ibd={} pruned={} pruneheight={:?}",
        info.chain,
        info.blocks,
        info.headers,
        info.initial_block_download,
        info.pruned,
        info.prune_height
    );
    if info.chain != "main" {
        warn!(
            "connected node is on chain '{}' (not 'main'); heights refer to that chain",
            info.chain
        );
    }
    if info.initial_block_download {
        warn!("node reports initialblockdownload=true; data may be incomplete");
    }
    if start_height > end_height {
        bail!("--start-height {start_height} is greater than --end-height {end_height}");
    }
    if info.blocks < end_height {
        if allow_partial {
            warn!(
                "node tip is {} < --end-height {}; --allow-partial set, scanning up to {}",
                info.blocks, end_height, info.blocks
            );
        } else {
            bail!(
                "node tip is at height {} but --end-height is {}; wait for bitcoind to sync or pass --allow-partial",
                info.blocks,
                end_height
            );
        }
    }
    if info.pruned {
        warn!(
            "node is pruned (pruneheight={:?}); old blocks may be unavailable",
            info.prune_height
        );
    }
    if let (true, Some(prune_height)) = (info.pruned, info.prune_height) {
        if start_height < prune_height {
            bail!(
                "--start-height {} is below the node's pruneheight {}; pruned blocks cannot be fetched. Use an archival node or --blk-dir",
                start_height,
                prune_height
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_prevouts_are_only_allowed_for_coinbase() {
        let mut block = json!({
            "time": 0,
            "tx": [{
                "txid": "coinbase",
                "hex": "00",
                "vin": [{ "coinbase": "00" }]
            }]
        });
        assert!(decode_verbose_block(&block, 0, None)
            .unwrap()
            .txs
            .is_empty());

        block["tx"].as_array_mut().unwrap().push(json!({
            "txid": "spending-tx",
            "hex": "00",
            "vin": [{ "txid": "coinbase", "vout": 0 }]
        }));
        let err = decode_verbose_block(&block, 0, None).unwrap_err();
        assert!(err
            .to_string()
            .contains("missing prevout for a non-coinbase input"));
    }

    #[test]
    fn btc_amount_parsing_is_exact() {
        assert_eq!(parse_btc_amount("0.00000000").unwrap(), 0);
        assert_eq!(parse_btc_amount("0").unwrap(), 0);
        assert_eq!(parse_btc_amount("1").unwrap(), 100_000_000);
        assert_eq!(parse_btc_amount("1.00000000").unwrap(), 100_000_000);
        assert_eq!(parse_btc_amount("0.00100000").unwrap(), 100_000);
        assert_eq!(parse_btc_amount("0.1").unwrap(), 10_000_000);
        assert_eq!(parse_btc_amount("0.12345678").unwrap(), 12_345_678);
        assert_eq!(
            parse_btc_amount("21000000.00000000").unwrap(),
            2_100_000_000_000_000
        );
        // Values that are not exactly representable as f64 still parse exactly.
        assert_eq!(parse_btc_amount("0.00000001").unwrap(), 1);
        assert_eq!(
            parse_btc_amount("123456.78901234").unwrap(),
            12_345_678_901_234
        );
        assert_eq!(parse_btc_amount("0.100000000").unwrap(), 10_000_000);
        assert_eq!(parse_btc_amount(" 2.5 ").unwrap(), 250_000_000);

        for bad in [
            "",
            "-0.1",
            "-1",
            "abc",
            "0.123456789",
            "1e-8",
            "1.2.3",
            "0x10",
            "1,5",
            ".",
        ] {
            assert!(parse_btc_amount(bad).is_err(), "should reject {bad:?}");
        }
        assert!(parse_btc_amount("99999999999999999999999").is_err());
    }

    #[test]
    fn amount_value_handles_numbers_and_strings() {
        let v: Value = serde_json::from_str("0.00100000").unwrap();
        assert_eq!(amount_value_to_string(&v).unwrap(), "0.00100000");
        assert_eq!(
            parse_btc_amount(&amount_value_to_string(&v).unwrap()).unwrap(),
            100_000
        );
        let v = json!("0.5");
        assert_eq!(amount_value_to_string(&v).unwrap(), "0.5");
        assert!(amount_value_to_string(&json!(null)).is_err());
    }
}
