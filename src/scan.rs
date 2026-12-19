//! Scan orchestration for the RPC source (`getblock <hash> 3`).
//!
//! Blocks are processed in height chunks. Within a chunk, blocks are fetched,
//! decoded and verified in parallel on a rayon pool; the chunk's records are
//! sorted by `(shard, pubkey, height, txid, input_index)` and appended to
//! per-shard run files. After the last chunk, each shard's run files are
//! k-way merged into Parquet plus metadata.

use crate::extract::ExtractStats;
use crate::model::Record;
use crate::output::{
    cleanup_runs, merge_shard, prepare_out_dir, RunWriter, ShardMeta, RUN_DIR_NAME,
};
use crate::rpc::{
    build_client, fetch_and_extract_block, get_chain_info, validate_chain_for_range, RpcOptions,
};
use anyhow::{bail, Context, Result};
use bitcoin::secp256k1::{Secp256k1, VerifyOnly};
use log::info;
use rayon::prelude::*;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Block-range and output configuration shared by all scan sources.
#[derive(Clone, Debug)]
pub struct ScanConfig {
    pub start_height: u32,
    /// Inclusive upper bound as requested by the user.
    pub end_height: u32,
    pub shards: u16,
    pub out_dir: PathBuf,
    /// Blocks per chunk (bound on in-memory records per chunk).
    pub chunk_blocks: u32,
    /// Worker threads for RPC fetching; 0 means rayon's default.
    pub threads: usize,
}

impl ScanConfig {
    pub fn validate(&self) -> Result<()> {
        if self.shards == 0 {
            bail!("--shards must be at least 1");
        }
        if self.chunk_blocks == 0 {
            bail!("--chunk-blocks must be at least 1");
        }
        if self.start_height > self.end_height {
            bail!(
                "--start-height {} is greater than --end-height {}",
                self.start_height,
                self.end_height
            );
        }
        Ok(())
    }
}

/// Final result of a completed scan.
#[derive(Debug, Clone)]
pub struct ScanSummary {
    pub start_height: u32,
    pub end_height: u32,
    pub blocks_scanned: u64,
    pub shards: u16,
    pub out_dir: PathBuf,
    pub stats: ExtractStats,
    pub total_records: u64,
    pub unique_pubkeys: u64,
    pub height_min: Option<u32>,
    pub height_max: Option<u32>,
    pub max_signatures_per_key: u64,
    pub shard_metas: Vec<ShardMeta>,
    pub elapsed: Duration,
}

/// Human-readable final summary (printed to stdout by the binary).
pub fn format_summary(s: &ScanSummary) -> String {
    let mut out = String::new();
    out.push_str("=== taproot-scan summary ===\n");
    out.push_str(&format!(
        "heights:              {}..={} ({} blocks scanned)\n",
        s.start_height, s.end_height, s.blocks_scanned
    ));
    out.push_str(&format!(
        "shards:               {} -> {}\n",
        s.shards,
        s.out_dir.display()
    ));
    out.push_str(&format!(
        "extracted records:    {} (verified BIP340 key-path signatures)\n",
        s.total_records
    ));
    out.push_str(&format!("unique pubkeys:       {}\n", s.unique_pubkeys));
    match (s.height_min, s.height_max) {
        (Some(lo), Some(hi)) => {
            out.push_str(&format!("record height range:  {lo}..={hi}\n"));
        }
        _ => out.push_str("record height range:  (none)\n"),
    }
    out.push_str(&format!(
        "non-coinbase txs:     {} ({} inputs)\n",
        s.stats.txs, s.stats.inputs
    ));
    out.push_str(&format!(
        "P2TR inputs:          {} ({} key-path records, {} script-path skipped, {} invalid signatures, {} malformed)\n",
        s.stats.p2tr_inputs,
        s.stats.records,
        s.stats.script_path,
        s.stats.invalid_signatures,
        s.stats.malformed
    ));
    out.push_str(&format!(
        "max signatures/key:   {}\n",
        s.max_signatures_per_key
    ));
    out.push_str(&format!(
        "elapsed:              {:.1}s\n",
        s.elapsed.as_secs_f64()
    ));
    out
}

fn progress_log(
    height: u32,
    start_height: u32,
    end_height: u32,
    total_records: u64,
    stats: &ExtractStats,
    elapsed: Duration,
) {
    let total_blocks = u64::from(end_height - start_height) + 1;
    let done_blocks = u64::from(height - start_height) + 1;
    let rate = if elapsed.as_secs_f64() > 0.0 {
        done_blocks as f64 / elapsed.as_secs_f64()
    } else {
        0.0
    };
    let pct = 100.0 * done_blocks as f64 / total_blocks as f64;
    info!(
        "progress: height {height}/{end_height} ({done_blocks}/{total_blocks} blocks, {pct:.1}%), records={total_records}, invalid={}, script_path={}, rate={rate:.1} blocks/s, elapsed={:.1}s",
        stats.rejected(),
        stats.script_path,
        elapsed.as_secs_f64()
    );
}

/// Merge all shard run files into Parquet + metadata and build the summary.
/// Shared by the RPC and blk-dir scan drivers.
pub fn finish_outputs(
    cfg: &ScanConfig,
    run_dir: &std::path::Path,
    mut stats: ExtractStats,
    started: Instant,
    effective_end: u32,
) -> Result<ScanSummary> {
    let mut shard_metas = Vec::with_capacity(usize::from(cfg.shards));
    let mut total_records = 0u64;
    let mut unique_pubkeys = 0u64;
    let mut height_min: Option<u32> = None;
    let mut height_max: Option<u32> = None;
    let mut max_signatures_per_key = 0u64;

    for shard in 0..cfg.shards {
        let meta = merge_shard(run_dir, &cfg.out_dir, shard)
            .with_context(|| format!("merging shard {shard}"))?;
        if meta.record_count > 0 {
            info!(
                "shard {:02}: records={} unique_pubkeys={} height_min={:?} height_max={:?}",
                shard,
                meta.record_count,
                meta.unique_pubkey_count,
                meta.height_min,
                meta.height_max
            );
            if let Some(&max_n) = meta.signatures_per_key_histogram.keys().next_back() {
                max_signatures_per_key = max_signatures_per_key.max(max_n);
            }
        } else {
            info!("shard {shard:02}: empty");
        }
        total_records += meta.record_count;
        unique_pubkeys += meta.unique_pubkey_count;
        if let Some(h) = meta.height_min {
            height_min = Some(height_min.map_or(h, |m| m.min(h)));
        }
        if let Some(h) = meta.height_max {
            height_max = Some(height_max.map_or(h, |m| m.max(h)));
        }
        shard_metas.push(meta);
    }

    if total_records != stats.records {
        bail!(
            "internal error: merged {total_records} records but extraction counted {}",
            stats.records
        );
    }
    // Keep stats.records as the authoritative count (identical by the check above).
    stats.records = total_records;

    Ok(ScanSummary {
        start_height: cfg.start_height,
        end_height: effective_end,
        blocks_scanned: u64::from(effective_end - cfg.start_height) + 1,
        shards: cfg.shards,
        out_dir: cfg.out_dir.clone(),
        stats,
        total_records,
        unique_pubkeys,
        height_min,
        height_max,
        max_signatures_per_key,
        shard_metas,
        elapsed: started.elapsed(),
    })
}

/// Run a full scan against a local bitcoind using `getblockhash` +
/// `getblock <hash> 3` for prevouts.
pub fn scan_rpc(opts: RpcOptions, cfg: ScanConfig, allow_partial: bool) -> Result<ScanSummary> {
    cfg.validate()?;
    let started = Instant::now();
    let client = build_client(&opts)?;
    let chain = get_chain_info(&client, &opts)?;
    validate_chain_for_range(&chain, cfg.start_height, cfg.end_height, allow_partial)?;
    let effective_end = cfg.end_height.min(chain.blocks);
    if cfg.start_height > effective_end {
        bail!(
            "--start-height {} is above the node tip {}; nothing to scan",
            cfg.start_height,
            effective_end
        );
    }

    prepare_out_dir(&cfg.out_dir)?;
    let run_dir = cfg.out_dir.join(RUN_DIR_NAME);
    let run_writer = RunWriter::new(&run_dir)?;

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(cfg.threads)
        .thread_name(|i| format!("taproot-scan-{i}"))
        .build()
        .context("building worker thread pool")?;
    let secp = Secp256k1::<VerifyOnly>::verification_only();
    // The startup checks used `client`; worker tasks create their own clients
    // below so each thread has its own persistent HTTP connection.
    drop(client);

    let mut stats = ExtractStats::default();
    let mut records: Vec<Record> = Vec::new();
    let total_blocks = u64::from(effective_end - cfg.start_height) + 1;
    let mut chunk_id = 0u64;
    let mut next_progress = 1000u64;
    let mut chunk_start = cfg.start_height;

    info!(
        "starting RPC scan: heights {}..={} ({} blocks), shards={}, chunk_blocks={}, threads={}",
        cfg.start_height,
        effective_end,
        total_blocks,
        cfg.shards,
        cfg.chunk_blocks,
        pool.current_num_threads()
    );

    loop {
        let chunk_end = effective_end.min(chunk_start.saturating_add(cfg.chunk_blocks - 1));
        let results: Vec<crate::rpc::BlockExtraction> = pool.install(|| {
            (chunk_start..=chunk_end)
                .into_par_iter()
                .map_init(
                    || build_client(&opts),
                    |client, height| {
                        let client = client
                            .as_ref()
                            .map_err(|e| anyhow::anyhow!("building RPC client: {e:#}"))?;
                        fetch_and_extract_block(client, &opts, &secp, height, cfg.shards)
                    },
                )
                .collect::<Result<Vec<_>>>()
        })?;
        for extraction in results {
            stats.merge(&extraction.stats);
            records.extend(extraction.records);
        }
        run_writer
            .write_chunk(chunk_id, &mut records)
            .with_context(|| {
                format!(
                    "writing run files for chunk {chunk_id} (height {chunk_start}..={chunk_end})"
                )
            })?;

        let done_blocks = u64::from(chunk_end - cfg.start_height) + 1;
        let is_last = chunk_end == effective_end;
        if done_blocks >= next_progress || is_last {
            progress_log(
                chunk_end,
                cfg.start_height,
                effective_end,
                stats.records,
                &stats,
                started.elapsed(),
            );
            while next_progress <= done_blocks {
                next_progress += 1000;
            }
        }
        chunk_id += 1;
        if is_last {
            break;
        }
        chunk_start = chunk_end + 1;
    }

    let summary = finish_outputs(&cfg, &run_dir, stats, started, effective_end)?;
    cleanup_runs(&run_dir)?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation_rejects_bad_inputs() {
        let base = ScanConfig {
            start_height: 0,
            end_height: 10,
            shards: 20,
            out_dir: PathBuf::from("unused"),
            chunk_blocks: 1000,
            threads: 0,
        };
        assert!(base.validate().is_ok());

        let mut bad = base.clone();
        bad.shards = 0;
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.chunk_blocks = 0;
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.start_height = 11;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn summary_format_mentions_record_count() {
        let summary = ScanSummary {
            start_height: 0,
            end_height: 962840,
            blocks_scanned: 962841,
            shards: 20,
            out_dir: PathBuf::from("./out/parquet"),
            stats: ExtractStats {
                records: 42,
                ..ExtractStats::default()
            },
            total_records: 42,
            unique_pubkeys: 7,
            height_min: Some(709_632),
            height_max: Some(962_840),
            max_signatures_per_key: 3,
            shard_metas: Vec::new(),
            elapsed: Duration::from_millis(1500),
        };
        let text = format_summary(&summary);
        assert!(text.contains("extracted records:    42"));
        assert!(text.contains("0..=962840"));
        assert!(text.contains("709632..=962840"));
    }
}
