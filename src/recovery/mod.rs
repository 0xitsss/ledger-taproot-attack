//! Offline weak-nonce analysis for verified Taproot key-path signatures.
//!
//! This module implements the single-signature checks and the nonce-reuse
//! graph of arXiv:2612.18307v1, Sections III-A and III-B. It is intentionally
//! separate from the scanner and from the pure verification mode of
//! `taproot-fastcheck`: no network access, no transactions, no signing.
//!
//! Output is append-only JSONL containing recovered private keys. Treat the
//! file as a secret.

mod edge;
mod jsonl;
pub(crate) mod reader;
mod reuse;
pub(crate) mod scalar;
mod single;
mod small_k;

use crate::extract::verify_bip340;
use crate::model::Record;
use anyhow::{bail, Context, Result};
use rayon::prelude::*;
use secp256k1::{Secp256k1, VerifyOnly};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub use reuse::ReuseStats;
pub use small_k::SmallKStats;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SmallKMode {
    /// Skip the small-nonce search.
    Off,
    /// BSGS for small inputs, Bloom range enumeration for large inputs.
    #[default]
    Auto,
    /// Shared baby-step table + per-signature giant steps.
    Bsgs,
    /// Bloom filter over signature `R_x`, then enumerate `kG` ranges.
    Bloom,
}

#[derive(Debug, Clone)]
pub struct RecoveryOptions {
    /// A single Parquet file or a directory of `shard_*.parquet`.
    pub input: PathBuf,
    /// Append-only JSONL destination.
    pub out_jsonl: PathBuf,
    /// Worker threads; 0 means all available cores.
    pub threads: usize,
    /// Maximum number of key-path records to analyze.
    pub limit: Option<usize>,
    /// Search raw nonces `k < 2^small_k_bits`, testing both `kG` and `-kG`.
    pub small_k_bits: u32,
    pub small_k_mode: SmallKMode,
    /// Re-verify each stored BIP340 signature before analyzing it.
    pub verify_signatures: bool,
    /// Run the low-priority `k=Q_x` / `k=Q_y` checks.
    pub include_pubkey_nonce: bool,
    /// Edge records per external-sort run (test knob; production default 1M).
    pub edge_sort_chunk: usize,
}

impl Default for RecoveryOptions {
    fn default() -> Self {
        Self {
            input: PathBuf::new(),
            out_jsonl: PathBuf::new(),
            threads: 0,
            limit: None,
            small_k_bits: 32,
            small_k_mode: SmallKMode::Auto,
            verify_signatures: true,
            include_pubkey_nonce: true,
            edge_sort_chunk: 1_000_000,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct RecoverySummary {
    pub rows_read: u64,
    pub keypath_records: u64,
    pub invalid_signatures: u64,
    pub analyzed: u64,
    pub output_lines: u64,
    pub findings_by_type: BTreeMap<String, u64>,
    pub underdetermined_components: u64,
    pub reuse: ReuseStats,
    pub small_k: SmallKStats,
    pub elapsed: Duration,
}

pub fn run_recovery(opts: &RecoveryOptions) -> Result<RecoverySummary> {
    if opts.limit == Some(0) {
        bail!("--limit must be at least 1");
    }
    if !(1..=32).contains(&opts.small_k_bits) {
        bail!("--small-k-bits must be in 1..=32");
    }
    // Validate and enumerate the input before creating the output file, so a
    // mistyped --in path cannot leave an empty JSONL behind.
    let _ = reader::discover_input_files(&opts.input)?;
    let started = Instant::now();
    let temp = tempfile::Builder::new()
        .prefix("taproot-fastcheck-")
        .tempdir()
        .context("creating temporary external-sort directory")?;
    let mut sorter = reuse::EdgeSorter::new(&temp.path().join("edges"), opts.edge_sort_chunk)?;
    let mut writer = jsonl::JsonlWriter::open(&opts.out_jsonl)?;
    log::warn!(
        "JSONL output {} contains recovered private keys; keep it local and never publish it",
        opts.out_jsonl.display()
    );

    let pool = build_pool(opts.threads)?;
    let secp = Secp256k1::new();
    let verify_secp = Secp256k1::<VerifyOnly>::verification_only();
    let mut summary = RecoverySummary::default();
    let include_pubkey_nonce = opts.include_pubkey_nonce;
    let verify_signatures = opts.verify_signatures;

    let reader_stats =
        reader::for_each_keypath_batch(&opts.input, opts.limit, |records| -> Result<()> {
            pool.install(|| -> Result<()> {
                let keypath_count = records.len() as u64;
                let valid: Vec<Record> = if verify_signatures {
                    records
                        .par_iter()
                        .copied()
                        .filter(|record| {
                            verify_bip340(
                                &verify_secp,
                                &record.pubkey,
                                &record.sig,
                                &record.sighash_e,
                            )
                        })
                        .collect()
                } else {
                    records
                };
                summary.invalid_signatures += keypath_count - valid.len() as u64;
                summary.analyzed += valid.len() as u64;

                let findings = single::analyze_batch(&secp, &valid, include_pubkey_nonce);
                for finding in findings {
                    writer.emit(finding)?;
                }
                for record in &valid {
                    sorter.push(edge::Edge::from_record(record))?;
                }
                Ok(())
            })
        })?;
    summary.rows_read = reader_stats.rows_read;
    summary.keypath_records = reader_stats.keypath_records;

    let run_paths = pool.install(move || sorter.finish())?;
    if summary.analyzed > 0 && !run_paths.is_empty() {
        pool.install(|| {
            small_k::analyze(
                &secp,
                &run_paths,
                summary.analyzed,
                opts.small_k_bits,
                opts.small_k_mode,
                &mut writer,
                &mut summary.small_k,
            )
        })?;
        reuse::analyze(&secp, &run_paths, &mut writer, &mut summary.reuse)?;
        summary.underdetermined_components = summary.reuse.underdetermined_components;
    }

    summary.output_lines = writer.lines();
    summary.findings_by_type = writer
        .counts_by_type()
        .into_iter()
        .map(|(check_type, count)| (check_type.to_string(), count))
        .collect();
    summary.elapsed = started.elapsed();
    Ok(summary)
}

fn build_pool(threads: usize) -> Result<rayon::ThreadPool> {
    let mut builder =
        rayon::ThreadPoolBuilder::new().thread_name(|i| format!("taproot-fastcheck-{i}"));
    if threads > 0 {
        builder = builder.num_threads(threads);
    }
    builder.build().context("building worker thread pool")
}

pub fn format_recovery_summary(s: &RecoverySummary) -> String {
    let mut out = String::new();
    out.push_str("=== taproot-fastcheck nonce analysis ===\n");
    out.push_str(&format!("rows read:                  {}\n", s.rows_read));
    out.push_str(&format!(
        "key-path records:           {}\n",
        s.keypath_records
    ));
    out.push_str(&format!(
        "invalid signatures skipped: {}\n",
        s.invalid_signatures
    ));
    out.push_str(&format!("analyzed valid signatures:  {}\n", s.analyzed));
    out.push_str(&format!("JSONL lines written:        {}\n", s.output_lines));
    out.push_str("findings by type:\n");
    if s.findings_by_type.is_empty() {
        out.push_str("  (none)\n");
    } else {
        for (check_type, count) in &s.findings_by_type {
            out.push_str(&format!("  {check_type}: {count}\n"));
        }
    }
    out.push_str("nonce-reuse graph:\n");
    out.push_str(&format!(
        "  distinct R_x:             {}\n",
        s.reuse.distinct_r
    ));
    out.push_str(&format!(
        "  repeated-nonce groups:    {}\n",
        s.reuse.reused_r_groups
    ));
    out.push_str(&format!(
        "  keys touching repeat:     {}\n",
        s.reuse.keys_in_reused_groups
    ));
    out.push_str(&format!(
        "  component edges:          {}\n",
        s.reuse.component_edges
    ));
    out.push_str(&format!(
        "  components:               {}\n",
        s.reuse.components
    ));
    out.push_str(&format!(
        "  cycles found/solved/failed: {}/{}/{}\n",
        s.reuse.cycles_found, s.reuse.cycles_solved, s.reuse.cycles_failed
    ));
    out.push_str(&format!(
        "  underdetermined components: {}\n",
        s.reuse.underdetermined_components
    ));
    out.push_str(&format!(
        "  keys recovered:           {}\n",
        s.reuse.recovered_keys
    ));
    out.push_str("small-nonce search:\n");
    out.push_str(&format!(
        "  mode:                     {}\n",
        if s.small_k.mode_used.is_empty() {
            "skipped"
        } else {
            s.small_k.mode_used
        }
    ));
    out.push_str(&format!("  max bits:                 {}\n", s.small_k.bits));
    out.push_str(&format!(
        "  candidates:               {}\n",
        s.small_k.candidates
    ));
    out.push_str(&format!("  hits:                     {}\n", s.small_k.hits));
    out.push_str(&format!(
        "  false positives:          {}\n",
        s.small_k.false_positives
    ));
    out.push_str(&format!(
        "  keys recovered:           {}\n",
        s.small_k.recovered
    ));
    out.push_str(&format!(
        "elapsed:                    {:.1}s\n",
        s.elapsed.as_secs_f64()
    ));
    out
}
