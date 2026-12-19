//! Offline scan from Bitcoin Core `blk*.dat` files.
//!
//! The scan runs in two passes:
//!
//! 1. Index every 80-byte block header in `blk*.dat` (seeking over block
//!    bodies), validate the claimed proof of work, and select the active chain
//!    by cumulative work back to the network's genesis block.
//! 2. Replay that chain from height 0 with an on-disk UTXO index (redb, keyed
//!    by `txid || vout`), extracting and verifying P2TR key-path signatures for
//!    the requested height range.
//!
//! This mode trusts the local block files: it verifies header proof of work,
//! header-chain linkage, block hashes, transaction merkle roots and prevout
//! availability, but does not implement full consensus/script validation.

use crate::extract::{extract_transaction, ExtractStats};
use crate::model::Record;
use crate::output::{cleanup_runs, prepare_out_dir, RunWriter, RUN_DIR_NAME};
use crate::scan::{finish_outputs, ScanConfig, ScanSummary};
use anyhow::{anyhow, bail, Context, Result};
use bitcoin::blockdata::block::{Block, Header};
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::consensus::deserialize;
use bitcoin::hashes::Hash as _;
use bitcoin::pow::Work;
use bitcoin::secp256k1::{Secp256k1, VerifyOnly};
use bitcoin::{Amount, BlockHash, Network, OutPoint, ScriptBuf, Transaction, TxOut};
use log::{debug, info, warn};
use redb::{Database, TableDefinition};
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// UTXO table: 36-byte key (`txid` internal bytes || `vout` LE u32) and value
/// (`value` sats LE u64 || `scriptPubKey` bytes).
const UTXOS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("utxos");
const UTXO_KEY_LEN: usize = 36;
/// Upper bound for redb's page cache (redb defaults to 1 GiB).
const UTXO_CACHE_BYTES: usize = 256 * 1024 * 1024;
/// Bitcoin Core treats scripts larger than this as unspendable.
const MAX_SCRIPT_SIZE: usize = 10_000;

const KNOWN_NETWORKS: [Network; 5] = [
    Network::Bitcoin,
    Network::Testnet,
    Network::Testnet4,
    Network::Signet,
    Network::Regtest,
];

fn network_for_magic(magic: [u8; 4]) -> Option<Network> {
    KNOWN_NETWORKS
        .into_iter()
        .find(|network| network.magic().to_bytes() == magic)
}

fn list_blk_files(blk_dir: &Path) -> Result<Vec<PathBuf>> {
    let metadata = fs::metadata(blk_dir)
        .with_context(|| format!("opening blocks directory {}", blk_dir.display()))?;
    if !metadata.is_dir() {
        bail!("blocks directory {} is not a directory", blk_dir.display());
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(blk_dir)
        .with_context(|| format!("listing blocks directory {}", blk_dir.display()))?
    {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("blk") && name.ends_with(".dat") {
            let path = entry.path();
            if path.is_file() {
                files.push(path);
            }
        }
    }
    files.sort();
    if files.is_empty() {
        bail!(
            "no blk*.dat files found in blocks directory {}",
            blk_dir.display()
        );
    }
    Ok(files)
}

type BlockXorKey = [u8; 8];

fn read_block_xor_key(blk_dir: &Path) -> Result<BlockXorKey> {
    let path = blk_dir.join("xor.dat");
    let contents = match fs::read(&path) {
        Ok(contents) => contents,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok([0; 8]),
        Err(err) => return Err(err).with_context(|| format!("reading {}", path.display())),
    };
    contents.try_into().map_err(|contents: Vec<u8>| {
        anyhow!(
            "{} contains {} bytes; expected an 8-byte block XOR key",
            path.display(),
            contents.len()
        )
    })
}

fn decode_block_bytes(key: BlockXorKey, offset: u64, bytes: &mut [u8]) {
    if key != [0; 8] {
        let start = (offset % 8) as usize;
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte ^= key[(start + index) % 8];
        }
    }
}

/// Header-index entry from pass 1.
struct BlockMeta {
    header: Header,
    hash: BlockHash,
    file_idx: usize,
    payload_offset: u64,
    size: u32,
}

/// Active-chain block reference used by pass 2.
struct ChainBlock {
    height: u32,
    hash: BlockHash,
    time: u32,
    file_idx: usize,
    payload_offset: u64,
    size: u32,
}

/// Pass 1: scan every `blk*.dat` file record by record, reading only magic,
/// size and the 80-byte header, and skipping over the block body.
fn index_block_files(files: &[PathBuf], xor_key: BlockXorKey) -> Result<(Network, Vec<BlockMeta>)> {
    let mut blocks: Vec<BlockMeta> = Vec::new();
    let mut seen: HashMap<BlockHash, usize> = HashMap::new();
    let mut network: Option<Network> = None;

    for (file_idx, path) in files.iter().enumerate() {
        let mut file =
            File::open(path).with_context(|| format!("opening block file {}", path.display()))?;
        let file_len = file
            .metadata()
            .with_context(|| format!("reading metadata of {}", path.display()))?
            .len();
        let mut offset = 0u64;

        while offset < file_len {
            let remaining = file_len - offset;
            let mut prefix = [0u8; 8 + Header::SIZE];
            let prefix_len = remaining.min(prefix.len() as u64) as usize;
            let prefix = &mut prefix[..prefix_len];
            file.seek(SeekFrom::Start(offset))
                .with_context(|| format!("seeking in {}", path.display()))?;
            file.read_exact(prefix).with_context(|| {
                format!(
                    "reading block record prefix in {} at offset {}",
                    path.display(),
                    offset
                )
            })?;
            // Preallocated space can be physically zero even when records are XORed.
            if prefix.iter().all(|&byte| byte == 0) {
                break;
            }
            decode_block_bytes(xor_key, offset, prefix);
            if remaining < 4 {
                if prefix.iter().all(|&byte| byte == 0) {
                    break;
                }
                bail!(
                    "truncated block record magic in {} at offset {} ({} trailing byte(s))",
                    path.display(),
                    offset,
                    remaining
                );
            }

            let magic: [u8; 4] = prefix[..4].try_into().unwrap();
            if magic == [0u8; 4] {
                // Bitcoin Core zero-fills preallocated blk files after the last block.
                break;
            }
            let Some(found_network) = network_for_magic(magic) else {
                bail!(
                    "unrecognized network magic {:02x?} in {} at offset {}",
                    magic,
                    path.display(),
                    offset
                );
            };
            match network {
                None => {
                    network = Some(found_network);
                    info!(
                        "blk-dir: detected {} network from {}",
                        found_network,
                        path.display()
                    );
                }
                Some(expected) if expected != found_network => {
                    bail!(
                        "mixed networks in blk files: expected {}, found {} in {} at offset {}",
                        expected,
                        found_network,
                        path.display(),
                        offset
                    );
                }
                Some(_) => {}
            }

            if remaining < 8 {
                bail!(
                    "truncated block record size in {} at offset {}",
                    path.display(),
                    offset
                );
            }
            let size = u32::from_le_bytes(prefix[4..8].try_into().unwrap());
            let payload_offset = offset + 8;
            let payload_end = payload_offset.checked_add(u64::from(size)).ok_or_else(|| {
                anyhow!(
                    "block size {} overflows offset in {} at offset {}",
                    size,
                    path.display(),
                    offset
                )
            })?;
            if payload_end > file_len {
                bail!(
                    "truncated block record in {} at offset {}: declared size {} needs {} bytes but only {} remain",
                    path.display(),
                    offset,
                    size,
                    size,
                    file_len - payload_offset
                );
            }
            if (size as usize) < Header::SIZE {
                bail!(
                    "invalid block size {} in {} at offset {} (smaller than {}-byte header)",
                    size,
                    path.display(),
                    offset,
                    Header::SIZE
                );
            }

            let header: Header = deserialize(&prefix[8..]).with_context(|| {
                format!(
                    "decoding block header in {} at offset {}",
                    path.display(),
                    payload_offset
                )
            })?;
            let hash = header.block_hash();
            match seen.entry(hash) {
                Entry::Occupied(_) => {
                    debug!(
                        "blk-dir: skipping duplicate block {} in {} at offset {}",
                        hash,
                        path.display(),
                        offset
                    );
                }
                Entry::Vacant(_) if !header.target().is_met_by(hash) => {
                    warn!(
                        "blk-dir: ignoring block header {} in {} at offset {}: hash does not meet its claimed target",
                        hash,
                        path.display(),
                        offset
                    );
                }
                Entry::Vacant(slot) => {
                    let idx = blocks.len();
                    slot.insert(idx);
                    blocks.push(BlockMeta {
                        header,
                        hash,
                        file_idx,
                        payload_offset,
                        size,
                    });
                }
            }
            offset = payload_end;
        }
    }

    let Some(network) = network else {
        bail!("no block records found in blk*.dat files");
    };
    if blocks.is_empty() {
        bail!("no valid proof-of-work block headers found in blk*.dat files");
    }
    Ok((network, blocks))
}

/// Select the maximum-cumulative-work header chain rooted at the network's
/// genesis block and return it in height order.
fn select_active_chain(network: Network, blocks: Vec<BlockMeta>) -> Result<Vec<ChainBlock>> {
    let network_genesis = genesis_block(network);
    let genesis_hash = network_genesis.block_hash();
    let by_hash: HashMap<BlockHash, usize> = blocks
        .iter()
        .enumerate()
        .map(|(idx, block)| (block.hash, idx))
        .collect();
    let Some(&genesis_idx) = by_hash.get(&genesis_hash) else {
        bail!(
            "genesis block {} for {} not found in blk*.dat files; a chain rooted at genesis is required",
            genesis_hash,
            network
        );
    };
    if blocks[genesis_idx].header != network_genesis.header {
        bail!(
            "genesis header for {} does not match the known genesis block",
            network
        );
    }

    let n = blocks.len();
    let mut resolved = vec![false; n];
    let mut cum_work: Vec<Option<Work>> = vec![None; n];
    resolved[genesis_idx] = true;
    cum_work[genesis_idx] = Some(blocks[genesis_idx].header.work());

    let mut path: Vec<usize> = Vec::new();
    let mut on_path: HashSet<usize> = HashSet::new();
    for start in 0..n {
        if resolved[start] {
            continue;
        }
        path.clear();
        on_path.clear();
        let mut cur = start;
        let mut connected = false;
        let mut base: Option<Work> = None;
        loop {
            if resolved[cur] {
                connected = true;
                base = cum_work[cur];
                break;
            }
            if !on_path.insert(cur) {
                // Cycle in prev_blockhash links.
                break;
            }
            path.push(cur);
            match by_hash.get(&blocks[cur].header.prev_blockhash).copied() {
                Some(parent) => cur = parent,
                None => break, // Not rooted in the available headers.
            }
        }
        if connected {
            if let Some(mut acc) = base {
                for &idx in path.iter().rev() {
                    acc = acc + blocks[idx].header.work();
                    cum_work[idx] = Some(acc);
                    resolved[idx] = true;
                }
                continue;
            }
        }
        // Unreachable from genesis (or cyclic): remember that it is resolved
        // with no chain work so later blocks referencing it are not re-walked.
        for &idx in &path {
            resolved[idx] = true;
        }
    }

    let mut best: Option<(usize, Work)> = None;
    for (idx, work) in cum_work.iter().enumerate() {
        let Some(work) = work else { continue };
        if best.is_none_or(|(_, best_work)| *work > best_work) {
            best = Some((idx, *work));
        }
    }
    let Some((tip_idx, _)) = best else {
        bail!(
            "no chain rooted at genesis block {} found in blk*.dat files",
            genesis_hash
        );
    };
    if n > (u32::MAX as usize) + 1 {
        bail!("block chain is too long for u32 heights");
    }

    let mut indices = Vec::new();
    let mut cur = tip_idx;
    loop {
        indices.push(cur);
        if cur == genesis_idx {
            break;
        }
        let parent_hash = blocks[cur].header.prev_blockhash;
        let parent = *by_hash.get(&parent_hash).ok_or_else(|| {
            anyhow!(
                "internal error: active chain parent {} missing",
                parent_hash
            )
        })?;
        if indices.len() > n {
            bail!("internal error: cycle while reconstructing active chain");
        }
        cur = parent;
    }
    indices.reverse();

    let chain: Vec<ChainBlock> = indices
        .into_iter()
        .enumerate()
        .map(|(height, idx)| {
            let block = &blocks[idx];
            ChainBlock {
                height: height as u32,
                hash: block.hash,
                time: block.header.time,
                file_idx: block.file_idx,
                payload_offset: block.payload_offset,
                size: block.size,
            }
        })
        .collect();
    Ok(chain)
}

struct BlockReader<'a> {
    files: &'a [PathBuf],
    current: Option<(usize, File)>,
    payload: Vec<u8>,
    xor_key: BlockXorKey,
}

impl<'a> BlockReader<'a> {
    fn new(files: &'a [PathBuf], xor_key: BlockXorKey) -> Self {
        Self {
            files,
            current: None,
            payload: Vec::new(),
            xor_key,
        }
    }

    fn read_block(&mut self, entry: &ChainBlock) -> Result<Block> {
        let need_open = match &self.current {
            Some((file_idx, _)) => *file_idx != entry.file_idx,
            None => true,
        };
        if need_open {
            let path = &self.files[entry.file_idx];
            let file = File::open(path)
                .with_context(|| format!("opening block file {}", path.display()))?;
            self.current = Some((entry.file_idx, file));
        }
        let path = &self.files[entry.file_idx];
        let file = &mut self
            .current
            .as_mut()
            .expect("block file was opened above")
            .1;
        file.seek(SeekFrom::Start(entry.payload_offset))
            .with_context(|| {
                format!(
                    "seeking to block {} at offset {} in {}",
                    entry.hash,
                    entry.payload_offset,
                    path.display()
                )
            })?;
        self.payload.resize(entry.size as usize, 0);
        file.read_exact(&mut self.payload).with_context(|| {
            format!(
                "reading block {} at height {} from {} offset {}",
                entry.hash,
                entry.height,
                path.display(),
                entry.payload_offset
            )
        })?;
        decode_block_bytes(self.xor_key, entry.payload_offset, &mut self.payload);
        let block: Block = deserialize(&self.payload).with_context(|| {
            format!(
                "decoding block {} at height {} from {} offset {}",
                entry.hash,
                entry.height,
                path.display(),
                entry.payload_offset
            )
        })?;
        if block.block_hash() != entry.hash {
            bail!(
                "block hash mismatch at height {}: indexed {}, decoded {}",
                entry.height,
                entry.hash,
                block.block_hash()
            );
        }
        if block.header.time != entry.time {
            bail!(
                "block header time mismatch for {} at height {}",
                entry.hash,
                entry.height
            );
        }
        if !block.check_merkle_root() {
            bail!(
                "merkle root mismatch in block {} at height {} ({})",
                entry.hash,
                entry.height,
                path.display()
            );
        }
        Ok(block)
    }
}

fn utxo_key(outpoint: &OutPoint) -> [u8; UTXO_KEY_LEN] {
    let mut key = [0u8; UTXO_KEY_LEN];
    key[..32].copy_from_slice(&outpoint.txid.to_byte_array());
    key[32..].copy_from_slice(&outpoint.vout.to_le_bytes());
    key
}

fn encode_utxo(txout: &TxOut) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + txout.script_pubkey.len());
    out.extend_from_slice(&txout.value.to_sat().to_le_bytes());
    out.extend_from_slice(txout.script_pubkey.as_bytes());
    out
}

fn decode_utxo(bytes: &[u8]) -> Result<TxOut> {
    if bytes.len() < 8 {
        bail!(
            "corrupt UTXO index entry: {} bytes (need at least 8)",
            bytes.len()
        );
    }
    let value = u64::from_le_bytes(bytes[..8].try_into().expect("checked length"));
    Ok(TxOut {
        value: Amount::from_sat(value),
        script_pubkey: ScriptBuf::from_bytes(bytes[8..].to_vec()),
    })
}

fn is_unspendable_output(txout: &TxOut) -> bool {
    let script = txout.script_pubkey.as_bytes();
    txout.script_pubkey.is_op_return() || script.len() > MAX_SCRIPT_SIZE
}

fn open_utxo_db(path: &Path) -> Result<Database> {
    if path.exists() {
        fs::remove_file(path)
            .with_context(|| format!("removing existing UTXO index {}", path.display()))?;
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).with_context(|| {
                format!("creating directory {} for UTXO index", parent.display())
            })?;
        }
    }
    let mut builder = Database::builder();
    builder.set_cache_size(UTXO_CACHE_BYTES);
    builder
        .create(path)
        .with_context(|| format!("creating UTXO index {}", path.display()))
}

/// Apply one transaction to the UTXO index, extracting records when
/// `scan_records` is set (height >= requested start height).
#[allow(clippy::too_many_arguments)]
fn apply_transaction(
    table: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
    secp: &Secp256k1<VerifyOnly>,
    tx: &Transaction,
    height: u32,
    block_time: i64,
    shards: u16,
    scan_records: bool,
    stats: &mut ExtractStats,
    records: &mut Vec<Record>,
) -> Result<()> {
    let txid = tx.compute_txid();

    if !tx.is_coinbase() {
        let mut prevouts = if scan_records {
            Vec::with_capacity(tx.input.len())
        } else {
            Vec::new()
        };
        for (input_idx, input) in tx.input.iter().enumerate() {
            let key = utxo_key(&input.previous_output);
            let removed = table.remove(key.as_slice()).with_context(|| {
                format!(
                    "removing spent outpoint {}:{} for input {input_idx} of tx {txid} at height {height}",
                    input.previous_output.txid, input.previous_output.vout
                )
            })?;
            let Some(removed) = removed else {
                bail!(
                    "missing prevout in UTXO index: txid={txid} input={input_idx} spends {}:{} at height {height}",
                    input.previous_output.txid,
                    input.previous_output.vout
                );
            };
            if scan_records {
                let prevout = decode_utxo(removed.value()).with_context(|| {
                    format!("decoding UTXO for input {input_idx} of tx {txid} at height {height}")
                })?;
                prevouts.push(prevout);
            }
        }

        if scan_records {
            let (tx_records, tx_stats) =
                extract_transaction(secp, tx, &prevouts, height, block_time, shards)
                    .with_context(|| format!("extracting tx {txid} at height {height}"))?;
            stats.merge(&tx_stats);
            records.extend(tx_records);
        }
    }

    for (vout, output) in tx.output.iter().enumerate() {
        if is_unspendable_output(output) {
            continue;
        }
        let vout_u32 = u32::try_from(vout).map_err(|_| anyhow!("too many outputs in tx {txid}"))?;
        let key = utxo_key(&OutPoint {
            txid,
            vout: vout_u32,
        });
        let value = encode_utxo(output);
        table
            .insert(key.as_slice(), value.as_slice())
            .with_context(|| {
                format!("inserting output {vout} of tx {txid} at height {height} into UTXO index")
            })?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn progress_log(
    height: u32,
    start_height: u32,
    effective_end: u32,
    stats: &ExtractStats,
    elapsed: Duration,
    total_blocks: u64,
    done_blocks: u64,
) {
    let phase = if height < start_height {
        "utxo-replay"
    } else {
        "scan"
    };
    let rate = if elapsed.as_secs_f64() > 0.0 {
        done_blocks as f64 / elapsed.as_secs_f64()
    } else {
        0.0
    };
    let pct = 100.0 * done_blocks as f64 / total_blocks as f64;
    info!(
        "progress ({phase}): height {height}/{effective_end} ({done_blocks}/{total_blocks} blocks, {pct:.1}%), records={}, invalid={}, script_path={}, rate={rate:.1} blocks/s, elapsed={:.1}s",
        stats.records,
        stats.rejected(),
        stats.script_path,
        elapsed.as_secs_f64()
    );
}

/// Scan a Bitcoin Core blocks directory without RPC.
///
/// `utxo_db` is always recreated (removed and rebuilt) and, unless
/// `keep_utxo_db` is set, deleted after a successful scan.
pub fn scan_blk_dir(
    blk_dir: &Path,
    utxo_db: &Path,
    keep_utxo_db: bool,
    cfg: ScanConfig,
    allow_partial: bool,
) -> Result<ScanSummary> {
    cfg.validate()?;
    let started = Instant::now();

    let files = list_blk_files(blk_dir)?;
    let xor_key = read_block_xor_key(blk_dir)?;
    let (network, blocks) = index_block_files(&files, xor_key)?;
    if network != Network::Bitcoin {
        warn!(
            "blk-dir: detected {} network (not mainnet); continuing",
            network
        );
    }
    let chain = select_active_chain(network, blocks)?;
    let tip_height = (chain.len() - 1) as u32;

    let effective_end = if cfg.end_height > tip_height {
        if !allow_partial {
            bail!(
                "--end-height {} is above the highest block available in blk files (tip {}); supply the complete chain or pass --allow-partial",
                cfg.end_height,
                tip_height
            );
        }
        warn!(
            "blk-dir: highest available block is {} but --end-height is {}; scanning only up to height {} (--allow-partial)",
            tip_height, cfg.end_height, tip_height
        );
        tip_height
    } else {
        cfg.end_height
    };
    if cfg.start_height > effective_end {
        bail!(
            "--start-height {} is above the highest available block {} (tip {}); nothing to scan",
            cfg.start_height,
            effective_end,
            tip_height
        );
    }

    info!(
        "starting blk-dir scan: network={}, blk files={}, active tip={} ({} blocks), heights {}..={} (effective end {}), shards={}, chunk_blocks={}",
        network,
        files.len(),
        tip_height,
        chain.len(),
        cfg.start_height,
        cfg.end_height,
        effective_end,
        cfg.shards,
        cfg.chunk_blocks
    );

    prepare_out_dir(&cfg.out_dir)?;
    let run_dir = cfg.out_dir.join(RUN_DIR_NAME);
    let run_writer = RunWriter::new(&run_dir)?;
    let db = open_utxo_db(utxo_db)?;
    let secp = Secp256k1::<VerifyOnly>::verification_only();
    let mut reader = BlockReader::new(&files, xor_key);
    let mut stats = ExtractStats::default();
    let mut records: Vec<Record> = Vec::new();
    let mut chunk_id = 0u64;
    let total_blocks = u64::from(effective_end) + 1;
    let chunk_size = u64::from(cfg.chunk_blocks);
    let mut chunk_start = 0u64;
    let end_u64 = u64::from(effective_end);

    while chunk_start <= end_u64 {
        let chunk_end = (chunk_start + chunk_size - 1).min(end_u64);
        let write_txn = db.begin_write().with_context(|| {
            format!("starting UTXO transaction for heights {chunk_start}..={chunk_end}")
        })?;
        {
            let mut table = write_txn.open_table(UTXOS).with_context(|| {
                format!("opening UTXO table for heights {chunk_start}..={chunk_end}")
            })?;
            for height_u64 in chunk_start..=chunk_end {
                let height = height_u64 as u32;
                let entry = chain.get(height as usize).ok_or_else(|| {
                    anyhow!(
                        "internal error: height {} missing from active chain",
                        height
                    )
                })?;
                let block = reader.read_block(entry)?;
                let block_time = i64::from(block.header.time);
                let scan_records = height >= cfg.start_height;
                for (tx_idx, tx) in block.txdata.iter().enumerate() {
                    if tx_idx == 0 && !tx.is_coinbase() {
                        bail!(
                            "block {} at height {} has no coinbase transaction first",
                            entry.hash,
                            height
                        );
                    }
                    if tx_idx > 0 && tx.is_coinbase() {
                        bail!(
                            "block {} at height {} has an unexpected coinbase transaction at index {}",
                            entry.hash,
                            height,
                            tx_idx
                        );
                    }
                    apply_transaction(
                        &mut table,
                        &secp,
                        tx,
                        height,
                        block_time,
                        cfg.shards,
                        scan_records,
                        &mut stats,
                        &mut records,
                    )
                    .with_context(|| {
                        format!(
                            "processing block {} at height {} (tx index {})",
                            entry.hash, height, tx_idx
                        )
                    })?;
                }
                let done_blocks = height_u64 + 1;
                if done_blocks % 1000 == 0 || height == effective_end {
                    progress_log(
                        height,
                        cfg.start_height,
                        effective_end,
                        &stats,
                        started.elapsed(),
                        total_blocks,
                        done_blocks,
                    );
                }
            }
        }
        write_txn.commit().with_context(|| {
            format!("committing UTXO index for heights {chunk_start}..={chunk_end}")
        })?;
        if !records.is_empty() {
            run_writer
                .write_chunk(chunk_id, &mut records)
                .with_context(|| {
                    format!(
                        "writing run files for chunk {chunk_id} (height {chunk_start}..={chunk_end})"
                    )
                })?;
        }
        chunk_id += 1;
        chunk_start = chunk_end + 1;
    }

    drop(reader);
    drop(db);

    let summary = finish_outputs(&cfg, &run_dir, stats, started, effective_end)?;
    cleanup_runs(&run_dir)?;
    if keep_utxo_db {
        info!("kept UTXO index database at {}", utxo_db.display());
    } else if utxo_db.exists() {
        fs::remove_file(utxo_db)
            .with_context(|| format!("removing UTXO index database {}", utxo_db.display()))?;
    }
    Ok(summary)
}
