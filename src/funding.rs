//! Read-only funded-key filtering for Parquet shards.
//!
//! The filter reads every public key from the input shards, asks a local
//! Bitcoin Core node which of those x-only keys currently have unspent P2TR
//! outputs, and writes new Parquet shards containing only records for those
//! keys. Two UTXO-query strategies are supported:
//!
//! * `scantxoutset` with `rawtr(<x-only key>)` descriptors (fast for modest
//!   candidate sets);
//! * an RPC block replay from Taproot activation to the tip that tracks only
//!   P2TR outpoints whose output key is in the candidate set (scales to the
//!   31-million-key corpus produced by a full scan).
//!
//! Original input shards are never modified. No private keys are read, signed
//! with, or published.

use crate::extract::parse_p2tr_pubkey;
use crate::output::{prepare_out_dir, write_meta, ShardMeta};
use crate::recovery::reader::discover_input_files;
use crate::rpc::{
    build_client, call_with_retry, get_chain_info, parse_btc_amount, validate_chain_for_range,
    RpcOptions,
};
use crate::verify::validate_schema;
use anyhow::{anyhow, bail, Context, Result};
use arrow::array::{BooleanArray, FixedSizeBinaryArray, UInt32Array};
use arrow::compute::filter_record_batch;
use bitcoin::consensus::encode::deserialize;
use bitcoin::hashes::Hash as _;
use bitcoin::Block;
use bitcoincore_rpc::Client;
use log::{info, warn};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::arrow::{ArrowWriter, ProjectionMask};
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;
use rayon::prelude::*;
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

const READ_BATCH_SIZE: usize = 65_536;
/// Height of Bitcoin mainnet Taproot activation (also the first height at
/// which a P2TR output can exist).
const MAINNET_TAPROOT_ACTIVATION: u32 = 709_632;
const SATS_PER_BTC: u64 = 100_000_000;

/// Format an exact satoshi amount as Bitcoin with eight decimal places.
pub fn format_btc(sats: u64) -> String {
    format!("{}.{:08} BTC", sats / SATS_PER_BTC, sats % SATS_PER_BTC)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UtxoMethod {
    /// Use `scantxoutset` when the candidate set fits under the auto limit,
    /// otherwise use RPC block replay, falling back to replay if the RPC fails.
    Auto,
    /// Force `scantxoutset` with one `rawtr` descriptor per candidate key.
    RpcScan,
    /// Force block replay from the configured/default start height to the tip.
    Replay,
}

impl UtxoMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::RpcScan => "scantxoutset",
            Self::Replay => "block-replay",
        }
    }
}

#[derive(Debug, Clone)]
pub struct FundingOptions {
    pub input: PathBuf,
    pub out_dir: PathBuf,
    pub rpc: RpcOptions,
    pub method: UtxoMethod,
    /// In `Auto` mode, use `scantxoutset` only when the distinct-key count is
    /// at most this value.
    pub auto_rpc_max_keys: usize,
    /// Blocks per parallel RPC fetch chunk in replay mode.
    pub chunk_blocks: u32,
    /// Worker threads (0 means rayon/available cores).
    pub threads: usize,
    /// Optional replay start height. `None` means Taproot activation on
    /// mainnet and 0 on other chains.
    pub start_height: Option<u32>,
    pub overwrite: bool,
}

impl FundingOptions {
    pub fn validate(&self) -> Result<()> {
        if self.chunk_blocks == 0 {
            bail!("--chunk-blocks must be at least 1");
        }
        let input_canon = fs::canonicalize(&self.input)
            .with_context(|| format!("resolving input {}", self.input.display()))?;
        if self.out_dir.exists() {
            let out_canon = fs::canonicalize(&self.out_dir)
                .with_context(|| format!("resolving output {}", self.out_dir.display()))?;
            if input_canon == out_canon {
                bail!(
                    "--out-dir must differ from --in ({}); original shards are never overwritten",
                    self.input.display()
                );
            }
            let non_empty = fs::read_dir(&self.out_dir)
                .with_context(|| format!("listing output directory {}", self.out_dir.display()))?
                .next()
                .is_some();
            if non_empty && !self.overwrite {
                bail!(
                    "output directory {} is not empty; choose a new --out-dir or pass --overwrite",
                    self.out_dir.display()
                );
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct FundingMatch {
    pub keys: Vec<[u8; 32]>,
    /// Current unspent P2TR balance for each key, in satoshis, aligned with `keys`.
    pub balances_sats: Vec<u64>,
    pub utxo_count: u64,
    pub total_sats: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardFundingSummary {
    pub shard: u16,
    /// Number of distinct funded x-only keys present in this input shard.
    pub funded_pubkeys: u64,
    /// Sum of current unspent P2TR outputs for those keys, in satoshis.
    pub balance_sats: u64,
}

impl ShardFundingSummary {
    pub fn balance_btc(&self) -> String {
        format_btc(self.balance_sats)
    }
}

#[derive(Debug, Clone)]
pub struct FundingSummary {
    pub input_files: usize,
    pub total_records_read: u64,
    pub unique_pubkeys: u64,
    pub method_used: &'static str,
    pub funded_pubkeys: u64,
    pub funded_utxos: u64,
    pub funded_balance_sats: u64,
    pub shard_balances: Vec<ShardFundingSummary>,
    pub kept_records: u64,
    pub kept_shards: usize,
    pub out_dir: PathBuf,
    pub elapsed: Duration,
}

impl FundingSummary {
    pub fn funded_balance_btc(&self) -> String {
        format_btc(self.funded_balance_sats)
    }
}

pub fn format_summary(summary: &FundingSummary) -> String {
    let mut out = String::new();
    out.push_str("=== taproot-filter summary ===\n");
    out.push_str(&format!("input files:          {}\n", summary.input_files));
    out.push_str(&format!(
        "records read:         {}\n",
        summary.total_records_read
    ));
    out.push_str(&format!(
        "unique pubkeys:       {}\n",
        summary.unique_pubkeys
    ));
    out.push_str(&format!("UTXO method:          {}\n", summary.method_used));
    out.push_str(&format!(
        "funded pubkeys:       {}\n",
        summary.funded_pubkeys
    ));
    out.push_str(&format!("funded UTXOs:         {}\n", summary.funded_utxos));
    out.push_str(&format!(
        "funded balance:       {}\n",
        format_btc(summary.funded_balance_sats)
    ));
    out.push_str("per-shard funded keys:\n");
    for shard in &summary.shard_balances {
        out.push_str(&format!(
            "  shard_{:02}:           {} funded keys, {}\n",
            shard.shard,
            shard.funded_pubkeys,
            format_btc(shard.balance_sats)
        ));
    }
    out.push_str(&format!("kept records:         {}\n", summary.kept_records));
    out.push_str(&format!("non-empty shards:     {}\n", summary.kept_shards));
    out.push_str(&format!(
        "filtered parquet dir: {}\n",
        summary.out_dir.display()
    ));
    out.push_str(&format!(
        "elapsed:              {:.1}s\n",
        summary.elapsed.as_secs_f64()
    ));
    out
}

struct TargetScan {
    files: Vec<PathBuf>,
    keys: Vec<[u8; 32]>,
    total_records: u64,
}

fn parse_shard_index(path: &Path) -> Result<u16> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("input path {} has no UTF-8 file name", path.display()))?;
    let rest = name
        .strip_prefix("shard_")
        .and_then(|s| s.strip_suffix(".parquet"))
        .ok_or_else(|| {
            anyhow!(
                "input file {} must be named shard_XX.parquet",
                path.display()
            )
        })?;
    rest.parse::<u16>()
        .with_context(|| format!("invalid shard number in {}", path.display()))
}

/// First pass: read only the `pubkey` column from every input shard and build
/// a globally sorted unique key list. Per-file sets are released immediately
/// so peak memory stays close to the final 32-byte key vector.
fn collect_target_keys(input: &Path) -> Result<TargetScan> {
    let files = discover_input_files(input)?;
    for path in &files {
        parse_shard_index(path)?;
    }
    let mut all_keys: Vec<[u8; 32]> = Vec::new();
    let mut total_records = 0u64;
    for (idx, path) in files.iter().enumerate() {
        let file = File::open(path)
            .with_context(|| format!("opening Parquet input {}", path.display()))?;
        let builder = ParquetRecordBatchReaderBuilder::try_new(file)
            .with_context(|| format!("reading Parquet metadata from {}", path.display()))?;
        validate_schema(&builder.schema().clone())
            .with_context(|| format!("unexpected schema in {}", path.display()))?;
        let mask = ProjectionMask::roots(builder.parquet_schema(), [0]);
        let reader = builder
            .with_projection(mask)
            .with_batch_size(READ_BATCH_SIZE)
            .build()
            .with_context(|| format!("building Parquet reader for {}", path.display()))?;
        let mut local: HashSet<[u8; 32]> = HashSet::new();
        for batch in reader {
            let batch = batch.with_context(|| format!("reading batch from {}", path.display()))?;
            total_records += batch.num_rows() as u64;
            let pubkeys = batch
                .column(0)
                .as_any()
                .downcast_ref::<FixedSizeBinaryArray>()
                .ok_or_else(|| {
                    anyhow!("pubkey column has unexpected type in {}", path.display())
                })?;
            for i in 0..batch.num_rows() {
                let bytes = pubkeys.value(i);
                if bytes.len() != 32 {
                    bail!(
                        "row in {} has pubkey length {} (expected 32)",
                        path.display(),
                        bytes.len()
                    );
                }
                local.insert(bytes.try_into().unwrap());
            }
        }
        let before = all_keys.len();
        all_keys.extend(local.drain());
        info!(
            "key pass {}/{}: {} -> {} distinct keys in file, {} global before dedup",
            idx + 1,
            files.len(),
            path.file_name().and_then(|n| n.to_str()).unwrap_or("?"),
            all_keys.len() - before,
            all_keys.len()
        );
    }
    all_keys.sort_unstable();
    all_keys.dedup();
    if all_keys.len() > u32::MAX as usize {
        bail!("more than u32::MAX distinct public keys are not supported");
    }
    Ok(TargetScan {
        files,
        keys: all_keys,
        total_records,
    })
}

#[derive(Debug)]
struct BlockOps {
    adds: Vec<(OutKey, u32, u64)>,
    spends: Vec<OutKey>,
}

/// Compact outpoint key (txid internal bytes + output index), 36 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct OutKey {
    txid: [u8; 32],
    vout: u32,
}

#[derive(Clone, PartialEq, Eq)]
struct ClientCacheKey {
    url: String,
    user: Option<String>,
    pass: Option<String>,
    timeout_secs: u64,
}

thread_local! {
    static CLIENT_CACHE: RefCell<Option<(ClientCacheKey, Rc<Client>)>> = const { RefCell::new(None) };
}

fn with_cached_client<T>(opts: &RpcOptions, f: impl FnOnce(&Client) -> Result<T>) -> Result<T> {
    let key = ClientCacheKey {
        url: opts.url.clone(),
        user: opts.user.clone(),
        pass: opts.pass.clone(),
        timeout_secs: opts.timeout_secs,
    };
    CLIENT_CACHE.with(|cache| {
        let mut slot = cache.borrow_mut();
        let replace = match slot.as_ref() {
            Some((cached, _)) => cached != &key,
            None => true,
        };
        if replace {
            *slot = Some((key, Rc::new(build_client(opts)?)));
        }
        let client = Rc::clone(&slot.as_ref().expect("client cache populated").1);
        drop(slot);
        f(&client)
    })
}

fn fetch_raw_block_ops(
    client: &Client,
    opts: &RpcOptions,
    height: u32,
    targets: &[[u8; 32]],
) -> Result<BlockOps> {
    let hash: String = call_with_retry(client, "getblockhash", &[json!(height)], opts)
        .with_context(|| format!("getblockhash({height})"))?;
    let raw_hex: String = call_with_retry(client, "getblock", &[json!(hash), json!(0)], opts)
        .with_context(|| format!("getblock({hash}, 0) at height {height}"))?;
    let raw = hex::decode(&raw_hex)
        .with_context(|| format!("decoding raw block hex at height {height}"))?;
    let block: Block = deserialize(&raw)
        .with_context(|| format!("consensus-decoding raw block at height {height} ({hash})"))?;
    let mut adds = Vec::new();
    let mut spends = Vec::new();
    for tx in &block.txdata {
        let txid = tx.compute_txid().to_byte_array();
        if !tx.is_coinbase() {
            spends.reserve(tx.input.len());
            for input in &tx.input {
                spends.push(OutKey {
                    txid: input.previous_output.txid.to_byte_array(),
                    vout: input.previous_output.vout,
                });
            }
        }
        for (vout, output) in tx.output.iter().enumerate() {
            let Some(pubkey) = parse_p2tr_pubkey(output.script_pubkey.as_bytes()) else {
                continue;
            };
            if let Ok(idx) = targets.binary_search(&pubkey) {
                let vout = u32::try_from(vout).context("output index exceeds u32")?;
                adds.push((OutKey { txid, vout }, idx as u32, output.value.to_sat()));
            }
        }
    }
    Ok(BlockOps { adds, spends })
}

/// Replay raw blocks from `start` through `tip`, tracking only P2TR outputs
/// whose x-only key is in the candidate set. Add all outputs of a chunk before
/// removing all inputs of that chunk: outpoints are globally unique, so the
/// resulting set is independent of within-chunk block order and correctly
/// cancels outputs created and spent in the same chunk.
fn replay_funded_keys(
    client: &Client,
    opts_rpc: &RpcOptions,
    targets: &[[u8; 32]],
    tip: u32,
    start: u32,
    chunk_blocks: u32,
    threads: usize,
) -> Result<FundingMatch> {
    if targets.is_empty() {
        return Ok(FundingMatch {
            keys: Vec::new(),
            balances_sats: Vec::new(),
            utxo_count: 0,
            total_sats: Some(0),
        });
    }
    if start > tip {
        bail!("replay start height {start} is above node tip {tip}");
    }
    let tip_hash_before: String = call_with_retry(client, "getblockhash", &[json!(tip)], opts_rpc)
        .with_context(|| format!("getblockhash({tip}) before replay"))?;
    let mut pool_builder =
        rayon::ThreadPoolBuilder::new().thread_name(|i| format!("taproot-filter-{i}"));
    if threads > 0 {
        pool_builder = pool_builder.num_threads(threads);
    }
    let pool = pool_builder
        .build()
        .context("building replay worker pool")?;

    let started = Instant::now();
    let total_blocks = u64::from(tip - start) + 1;
    let mut unspent: HashMap<OutKey, (u32, u64)> = HashMap::new();
    let mut next_progress = 1000u64;
    let mut chunk_start = start;
    let mut chunk_id = 0u64;

    info!(
        "replay RPC scan: heights {}..={} ({} blocks), targets={}, chunk_blocks={}, threads={}",
        start,
        tip,
        total_blocks,
        targets.len(),
        chunk_blocks,
        pool.current_num_threads()
    );

    loop {
        let chunk_end = tip.min(chunk_start.saturating_add(chunk_blocks - 1));
        let results: Vec<BlockOps> = pool.install(|| {
            (chunk_start..=chunk_end)
                .into_par_iter()
                .map(|height| {
                    with_cached_client(opts_rpc, |client| {
                        fetch_raw_block_ops(client, opts_rpc, height, targets)
                    })
                })
                .collect::<Result<Vec<_>>>()
        })?;
        // Adds first, then spends, as justified in the function comment.
        for block in &results {
            for &(outpoint, key_idx, value_sats) in &block.adds {
                unspent.insert(outpoint, (key_idx, value_sats));
            }
        }
        for block in &results {
            for &outpoint in &block.spends {
                unspent.remove(&outpoint);
            }
        }
        drop(results);

        let done = u64::from(chunk_end - start) + 1;
        if done >= next_progress || chunk_end == tip {
            let elapsed = started.elapsed().as_secs_f64();
            let rate = if elapsed > 0.0 {
                done as f64 / elapsed
            } else {
                0.0
            };
            info!(
                "replay progress: height {chunk_end}/{tip} ({done}/{total_blocks} blocks, {:.1}%), unspent_target_utxos={}, rate={rate:.2} blocks/s, elapsed={elapsed:.1}s",
                100.0 * done as f64 / total_blocks as f64,
                unspent.len(),
            );
            while next_progress <= done {
                next_progress += 1000;
            }
        }
        chunk_id += 1;
        if chunk_end == tip {
            break;
        }
        chunk_start = chunk_end + 1;
    }

    let tip_hash_after: String = call_with_retry(client, "getblockhash", &[json!(tip)], opts_rpc)
        .with_context(|| format!("getblockhash({tip}) after replay"))?;
    if !tip_hash_after.eq_ignore_ascii_case(&tip_hash_before) {
        bail!(
            "node tip changed during replay ({} -> {}); rerun the filter for a consistent UTXO snapshot",
            tip_hash_before,
            tip_hash_after
        );
    }

    let mut balances_by_idx: BTreeMap<u32, u64> = BTreeMap::new();
    for &(key_idx, value_sats) in unspent.values() {
        let entry = balances_by_idx.entry(key_idx).or_insert(0);
        *entry = entry.saturating_add(value_sats);
    }
    let keys = balances_by_idx
        .keys()
        .map(|&i| targets[i as usize])
        .collect::<Vec<_>>();
    let balances_sats = balances_by_idx.values().copied().collect::<Vec<_>>();
    let total_sats = balances_sats
        .iter()
        .copied()
        .fold(0u64, u64::saturating_add);
    let utxo_count = unspent.len() as u64;
    info!(
        "replay complete: {} funded keys, {} unspent target UTXOs, balance {} ({} chunks)",
        keys.len(),
        utxo_count,
        format_btc(total_sats),
        chunk_id
    );
    Ok(FundingMatch {
        keys,
        balances_sats,
        utxo_count,
        total_sats: Some(total_sats),
    })
}

fn unspent_amount_sats(value: &Value) -> Option<u64> {
    let text = match value {
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        _ => return None,
    };
    parse_btc_amount(&text).ok()
}

fn rpc_scantxoutset(
    client: &Client,
    opts: &RpcOptions,
    targets: &[[u8; 32]],
) -> Result<FundingMatch> {
    if targets.is_empty() {
        return Ok(FundingMatch {
            keys: Vec::new(),
            balances_sats: Vec::new(),
            utxo_count: 0,
            total_sats: Some(0),
        });
    }
    let descriptors: Vec<String> = targets
        .iter()
        .map(|pubkey| format!("rawtr({})", hex::encode(pubkey)))
        .collect();
    info!(
        "querying scantxoutset with {} rawtr descriptors",
        descriptors.len()
    );
    let result: Value = call_with_retry(
        client,
        "scantxoutset",
        &[json!("start"), json!(descriptors)],
        opts,
    )
    .context("scantxoutset")?;
    if result.get("success").and_then(|v| v.as_bool()) != Some(true) {
        bail!(
            "scantxoutset did not report success: {}",
            serde_json::to_string(&result).unwrap_or_else(|_| "<unprintable>".to_string())
        );
    }
    let unspents = result
        .get("unspents")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow!("scantxoutset response is missing 'unspents'"))?;
    let mut balances_by_idx: BTreeMap<u32, u64> = BTreeMap::new();
    let mut utxo_count = 0u64;
    for unspent in unspents {
        let script_hex = unspent
            .get("scriptPubKey")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("scantxoutset unspent is missing scriptPubKey"))?;
        let script = hex::decode(script_hex).context("decoding unspent scriptPubKey hex")?;
        let Some(pubkey) = parse_p2tr_pubkey(&script) else {
            continue;
        };
        let Ok(idx) = targets.binary_search(&pubkey) else {
            continue;
        };
        let amount = unspent
            .get("amount")
            .and_then(unspent_amount_sats)
            .ok_or_else(|| anyhow!("scantxoutset unspent is missing a valid BTC amount"))?;
        let entry = balances_by_idx.entry(idx as u32).or_insert(0);
        *entry = entry.saturating_add(amount);
        utxo_count += 1;
    }
    let keys = balances_by_idx
        .keys()
        .map(|&i| targets[i as usize])
        .collect::<Vec<_>>();
    let balances_sats = balances_by_idx.values().copied().collect::<Vec<_>>();
    let total_sats = balances_sats
        .iter()
        .copied()
        .fold(0u64, u64::saturating_add);
    info!(
        "scantxoutset complete: {} funded keys, {} unspent outputs, balance {}",
        keys.len(),
        utxo_count,
        format_btc(total_sats)
    );
    Ok(FundingMatch {
        keys,
        balances_sats,
        utxo_count,
        total_sats: Some(total_sats),
    })
}

struct FilteredShardStats {
    record_count: u64,
    unique_pubkey_count: u64,
    balance_sats: u64,
    height_min: Option<u32>,
    height_max: Option<u32>,
    histogram: BTreeMap<u64, u64>,
    current_pubkey: Option<[u8; 32]>,
    current_key_count: u64,
    current_key_balance_sats: u64,
}

impl FilteredShardStats {
    fn new() -> Self {
        Self {
            record_count: 0,
            unique_pubkey_count: 0,
            balance_sats: 0,
            height_min: None,
            height_max: None,
            histogram: BTreeMap::new(),
            current_pubkey: None,
            current_key_count: 0,
            current_key_balance_sats: 0,
        }
    }

    fn push(&mut self, pubkey: [u8; 32], height: u32, balance_sats: u64) {
        self.record_count += 1;
        self.height_min = Some(match self.height_min {
            Some(h) => h.min(height),
            None => height,
        });
        self.height_max = Some(match self.height_max {
            Some(h) => h.max(height),
            None => height,
        });
        match self.current_pubkey {
            Some(pk) if pk == pubkey => self.current_key_count += 1,
            Some(_) => {
                *self.histogram.entry(self.current_key_count).or_insert(0) += 1;
                self.unique_pubkey_count += 1;
                self.balance_sats = self
                    .balance_sats
                    .saturating_add(self.current_key_balance_sats);
                self.current_pubkey = Some(pubkey);
                self.current_key_count = 1;
                self.current_key_balance_sats = balance_sats;
            }
            None => {
                self.current_pubkey = Some(pubkey);
                self.current_key_count = 1;
                self.unique_pubkey_count += 1;
                self.current_key_balance_sats = balance_sats;
            }
        }
    }

    fn finish(mut self, shard: u16) -> (ShardMeta, u64) {
        if self.current_pubkey.is_some() {
            *self.histogram.entry(self.current_key_count).or_insert(0) += 1;
            self.balance_sats = self
                .balance_sats
                .saturating_add(self.current_key_balance_sats);
        }
        let meta = ShardMeta {
            shard,
            record_count: self.record_count,
            unique_pubkey_count: self.unique_pubkey_count,
            height_min: self.height_min,
            height_max: self.height_max,
            signatures_per_key_histogram: self.histogram,
        };
        (meta, self.balance_sats)
    }
}

struct ShardFilterResult {
    kept_records: u64,
    unique_pubkeys: u64,
    balance_sats: u64,
}

fn replace_file(tmp: &Path, final_path: &Path) -> Result<()> {
    if final_path.exists() {
        fs::remove_file(final_path)
            .with_context(|| format!("removing existing {}", final_path.display()))?;
    }
    fs::rename(tmp, final_path)
        .with_context(|| format!("renaming {} to {}", tmp.display(), final_path.display()))
}

fn filter_one_shard(
    in_path: &Path,
    out_dir: &Path,
    funded_keys: &[[u8; 32]],
    funded_balances_sats: &[u64],
) -> Result<(u16, ShardFilterResult)> {
    debug_assert_eq!(funded_keys.len(), funded_balances_sats.len());
    let shard = parse_shard_index(in_path)?;
    let file = File::open(in_path)
        .with_context(|| format!("opening Parquet input {}", in_path.display()))?;
    let builder = ParquetRecordBatchReaderBuilder::try_new(file)
        .with_context(|| format!("reading Parquet metadata from {}", in_path.display()))?;
    let schema = builder.schema().clone();
    validate_schema(&schema)
        .with_context(|| format!("unexpected schema in {}", in_path.display()))?;
    let reader = builder
        .with_batch_size(READ_BATCH_SIZE)
        .build()
        .with_context(|| format!("building Parquet reader for {}", in_path.display()))?;

    let props = WriterProperties::builder()
        .set_compression(Compression::ZSTD(ZstdLevel::default()))
        .build();
    let file_name = in_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("input path {} has no UTF-8 name", in_path.display()))?;
    let final_path = out_dir.join(file_name);
    let tmp_path = out_dir.join(format!("{file_name}.tmp"));
    let out_file =
        File::create(&tmp_path).with_context(|| format!("creating {}", tmp_path.display()))?;
    let mut writer = ArrowWriter::try_new(BufWriter::new(out_file), schema, Some(props))
        .with_context(|| format!("initializing Parquet writer for shard {shard}"))?;
    let mut stats = FilteredShardStats::new();
    let mut last_pubkey: Option<[u8; 32]> = None;
    let mut last_balance_sats: Option<u64> = None;

    for batch in reader {
        let batch = batch.with_context(|| format!("reading batch from {}", in_path.display()))?;
        let pubkeys = batch
            .column(0)
            .as_any()
            .downcast_ref::<FixedSizeBinaryArray>()
            .ok_or_else(|| anyhow!("pubkey column has unexpected type in {}", in_path.display()))?;
        let heights = batch
            .column(6)
            .as_any()
            .downcast_ref::<UInt32Array>()
            .ok_or_else(|| anyhow!("height column has unexpected type in {}", in_path.display()))?;
        let mut flags = Vec::with_capacity(batch.num_rows());
        for i in 0..batch.num_rows() {
            let bytes = pubkeys.value(i);
            if bytes.len() != 32 {
                bail!(
                    "row in {} has pubkey length {} (expected 32)",
                    in_path.display(),
                    bytes.len()
                );
            }
            let pubkey: [u8; 32] = bytes.try_into().unwrap();
            let balance_sats = if last_pubkey == Some(pubkey) {
                last_balance_sats
            } else {
                last_pubkey = Some(pubkey);
                last_balance_sats = funded_keys
                    .binary_search(&pubkey)
                    .ok()
                    .map(|idx| funded_balances_sats[idx]);
                last_balance_sats
            };
            flags.push(balance_sats.is_some());
            if let Some(balance_sats) = balance_sats {
                stats.push(pubkey, heights.value(i), balance_sats);
            }
        }
        if flags.iter().any(|&b| b) {
            let predicate = BooleanArray::from(flags);
            let filtered = filter_record_batch(&batch, &predicate)
                .with_context(|| format!("filtering batch from {}", in_path.display()))?;
            writer
                .write(&filtered)
                .with_context(|| format!("writing filtered batch for shard {shard}"))?;
        }
    }
    writer
        .close()
        .with_context(|| format!("finalizing filtered Parquet file for shard {shard}"))?;
    replace_file(&tmp_path, &final_path)?;

    let (meta, balance_sats) = stats.finish(shard);
    if meta.record_count > 0 {
        info!(
            "filtered shard {:02}: kept {} records, {} funded keys, balance {}",
            shard,
            meta.record_count,
            meta.unique_pubkey_count,
            format_btc(balance_sats)
        );
    }
    let result = ShardFilterResult {
        kept_records: meta.record_count,
        unique_pubkeys: meta.unique_pubkey_count,
        balance_sats,
    };
    write_meta(out_dir, &meta)?;
    Ok((shard, result))
}

fn write_filtered_shards(
    input_files: &[PathBuf],
    out_dir: &Path,
    funded_keys: &[[u8; 32]],
    funded_balances_sats: &[u64],
) -> Result<(u64, usize, Vec<ShardFundingSummary>)> {
    if funded_keys.len() != funded_balances_sats.len() {
        bail!("internal error: funded key/balance length mismatch");
    }
    prepare_out_dir(out_dir)?;
    let mut kept_records = 0u64;
    let mut kept_shards = 0usize;
    let mut shard_balances = Vec::with_capacity(input_files.len());
    for path in input_files {
        let (shard, result) = filter_one_shard(path, out_dir, funded_keys, funded_balances_sats)
            .with_context(|| format!("filtering {}", path.display()))?;
        kept_records += result.kept_records;
        if result.kept_records > 0 {
            kept_shards += 1;
        }
        shard_balances.push(ShardFundingSummary {
            shard,
            funded_pubkeys: result.unique_pubkeys,
            balance_sats: result.balance_sats,
        });
    }
    shard_balances.sort_unstable_by_key(|item| item.shard);
    Ok((kept_records, kept_shards, shard_balances))
}

/// Run the full filter: scan keys, query the node for current unspent P2TR
/// outputs, stream filtered copies to `out_dir`, and return aggregate counts.
pub fn run_funding(opts: &FundingOptions) -> Result<FundingSummary> {
    let started = Instant::now();
    opts.validate()?;
    let targets = collect_target_keys(&opts.input)?;
    info!(
        "input scan complete: {} files, {} records, {} distinct public keys",
        targets.files.len(),
        targets.total_records,
        targets.keys.len()
    );

    let client = build_client(&opts.rpc)?;
    let chain = get_chain_info(&client, &opts.rpc)?;
    if chain.initial_block_download {
        warn!("node reports initialblockdownload=true; UTXO state may be incomplete");
    }

    let start_height = opts.start_height.unwrap_or(if chain.chain == "main" {
        MAINNET_TAPROOT_ACTIVATION
    } else {
        0
    });
    let method_used;

    let matched = if targets.keys.is_empty() {
        method_used = "none (no input keys)";
        FundingMatch {
            keys: Vec::new(),
            balances_sats: Vec::new(),
            utxo_count: 0,
            total_sats: Some(0),
        }
    } else {
        match opts.method {
            UtxoMethod::RpcScan => {
                method_used = "scantxoutset";
                rpc_scantxoutset(&client, &opts.rpc, &targets.keys)?
            }
            UtxoMethod::Replay => {
                validate_chain_for_range(&chain, start_height, chain.blocks, false)?;
                method_used = "block-replay";
                replay_funded_keys(
                    &client,
                    &opts.rpc,
                    &targets.keys,
                    chain.blocks,
                    start_height,
                    opts.chunk_blocks,
                    opts.threads,
                )?
            }
            UtxoMethod::Auto => {
                if targets.keys.len() <= opts.auto_rpc_max_keys {
                    match rpc_scantxoutset(&client, &opts.rpc, &targets.keys) {
                        Ok(found) => {
                            method_used = "scantxoutset";
                            found
                        }
                        Err(err) => {
                            warn!(
                                "scantxoutset failed ({err:#}); falling back to RPC block replay"
                            );
                            validate_chain_for_range(&chain, start_height, chain.blocks, false)?;
                            method_used = "block-replay";
                            replay_funded_keys(
                                &client,
                                &opts.rpc,
                                &targets.keys,
                                chain.blocks,
                                start_height,
                                opts.chunk_blocks,
                                opts.threads,
                            )?
                        }
                    }
                } else {
                    info!(
                        "{} distinct keys exceed --auto-rpc-max-keys {}; using block replay",
                        targets.keys.len(),
                        opts.auto_rpc_max_keys
                    );
                    validate_chain_for_range(&chain, start_height, chain.blocks, false)?;
                    method_used = "block-replay";
                    replay_funded_keys(
                        &client,
                        &opts.rpc,
                        &targets.keys,
                        chain.blocks,
                        start_height,
                        opts.chunk_blocks,
                        opts.threads,
                    )?
                }
            }
        }
    };

    let FundingMatch {
        keys: funded,
        balances_sats: funded_balances_sats,
        utxo_count: funded_utxos,
        total_sats,
    } = matched;
    if funded.len() != funded_balances_sats.len() {
        bail!("internal error: funded key/balance length mismatch");
    }
    if !funded.windows(2).all(|pair| pair[0] < pair[1]) {
        bail!("internal error: funded keys are not sorted and unique");
    }
    // Defensive: all returned keys must be from the target set.
    for key in &funded {
        if targets.keys.binary_search(key).is_err() {
            bail!("internal error: RPC returned a key outside the input target set");
        }
    }
    let funded_balance_sats = funded_balances_sats
        .iter()
        .copied()
        .fold(0u64, u64::saturating_add);
    if let Some(total_sats) = total_sats {
        if total_sats != funded_balance_sats {
            bail!("internal error: funded balance total does not match per-key balances");
        }
    }

    let (kept_records, kept_shards, shard_balances) = write_filtered_shards(
        &targets.files,
        &opts.out_dir,
        &funded,
        &funded_balances_sats,
    )?;

    Ok(FundingSummary {
        input_files: targets.files.len(),
        total_records_read: targets.total_records,
        unique_pubkeys: targets.keys.len() as u64,
        method_used,
        funded_pubkeys: funded.len() as u64,
        funded_utxos,
        funded_balance_sats,
        shard_balances,
        kept_records,
        kept_shards,
        out_dir: opts.out_dir.clone(),
        elapsed: started.elapsed(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::shard_file_name;
    use crate::rpc::RpcOptions;
    use tempfile::tempdir;

    #[test]
    fn parse_shard_index_requires_expected_name() {
        assert_eq!(
            parse_shard_index(Path::new("x/shard_07.parquet")).unwrap(),
            7
        );
        assert!(parse_shard_index(Path::new("x/other.parquet")).is_err());
        assert!(parse_shard_index(Path::new("x/shard_xx.parquet")).is_err());
    }

    #[test]
    fn output_dir_must_differ_from_input_and_be_empty() {
        let tmp = tempdir().unwrap();
        let input = tmp.path().join("in");
        fs::create_dir_all(&input).unwrap();
        fs::write(input.join(shard_file_name(0)), b"x").unwrap();
        let rpc = RpcOptions::default();
        let same = FundingOptions {
            input: input.clone(),
            out_dir: input.clone(),
            rpc: rpc.clone(),
            method: UtxoMethod::Auto,
            auto_rpc_max_keys: 100,
            chunk_blocks: 10,
            threads: 1,
            start_height: None,
            overwrite: false,
        };
        assert!(same.validate().is_err());
        let nonempty = tmp.path().join("out");
        fs::create_dir_all(&nonempty).unwrap();
        fs::write(nonempty.join("keep.txt"), b"x").unwrap();
        let mut opts = same.clone();
        opts.out_dir = nonempty;
        assert!(opts.validate().is_err());
        opts.overwrite = true;
        assert!(opts.validate().is_ok());
    }
}
