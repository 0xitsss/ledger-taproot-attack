//! Independent verification of written shards (`taproot-fastcheck`).
//!
//! Streams every `shard_*.parquet` file in Arrow batches and re-verifies each
//! stored signature with BIP340 (`sG = R + eQ` against the stored pubkey and
//! `sighash_e`). It also checks per-shard ordering, shard assignment and, when
//! present, the metadata JSON.

use crate::extract::verify_bip340_with_key;
use crate::model::{shard_for_pubkey, Record};
use crate::output::{arrow_schema, meta_file_name, shard_file_name, ShardMeta};
use anyhow::{anyhow, bail, Context, Result};
use arrow::array::{
    BooleanArray, FixedSizeBinaryArray, Int64Array, UInt16Array, UInt32Array, UInt8Array,
};
use arrow::datatypes::SchemaRef;
use arrow::record_batch::RecordBatch;
use bitcoin::secp256k1::{Secp256k1, VerifyOnly, XOnlyPublicKey};
use log::{info, warn};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const VERIFY_BATCH_SIZE: usize = 65_536;
const SIGNATURES_PER_TASK: usize = 1_024;

/// Options for verifying a shard directory.
#[derive(Debug, Clone)]
pub struct FastcheckOptions {
    pub in_dir: PathBuf,
    /// Expected shard count. `None` auto-detects from `shard_*.parquet` files.
    pub shards: Option<u16>,
    /// Worker threads (0 = all available cores).
    pub threads: usize,
    /// Compare computed statistics with `shard_XX.meta.json`.
    pub check_meta: bool,
}

/// Verification result for one shard file.
#[derive(Debug, Clone, Default)]
pub struct ShardReport {
    pub shard: u16,
    pub records: u64,
    pub valid: u64,
    pub invalid: u64,
    pub sort_violations: u64,
    pub shard_mismatches: u64,
    pub non_keypath: u64,
    pub meta_issues: Vec<String>,
    /// Fatal problem that prevented checking the shard (missing/invalid file, schema mismatch).
    pub error: Option<String>,
}

impl ShardReport {
    /// True when the shard passed every check.
    pub fn is_ok(&self) -> bool {
        self.error.is_none()
            && self.invalid == 0
            && self.sort_violations == 0
            && self.shard_mismatches == 0
            && self.meta_issues.is_empty()
    }
}

/// Verification result for the whole directory.
#[derive(Debug, Clone)]
pub struct FastcheckSummary {
    pub in_dir: PathBuf,
    pub shards: u16,
    pub reports: Vec<ShardReport>,
    pub elapsed: Duration,
}

impl FastcheckSummary {
    pub fn total_records(&self) -> u64 {
        self.reports.iter().map(|r| r.records).sum()
    }
    pub fn total_valid(&self) -> u64 {
        self.reports.iter().map(|r| r.valid).sum()
    }
    pub fn total_invalid(&self) -> u64 {
        self.reports.iter().map(|r| r.invalid).sum()
    }
    /// True if every shard passed all checks.
    pub fn is_ok(&self) -> bool {
        self.reports.iter().all(ShardReport::is_ok)
    }
}

/// Human-readable report (printed to stdout by the binary).
pub fn format_fastcheck_summary(s: &FastcheckSummary) -> String {
    let mut out = String::new();
    out.push_str("=== taproot-fastcheck summary ===\n");
    out.push_str(&format!("input:            {}\n", s.in_dir.display()));
    out.push_str(&format!("shards checked:   {}\n", s.reports.len()));
    out.push_str(&format!("records:          {}\n", s.total_records()));
    out.push_str(&format!(
        "valid signatures: {} ({})\n",
        s.total_valid(),
        if s.total_invalid() == 0 {
            "all BIP340 checks passed".to_string()
        } else {
            format!("{} INVALID", s.total_invalid())
        }
    ));
    let sort_violations: u64 = s.reports.iter().map(|r| r.sort_violations).sum();
    let shard_mismatches: u64 = s.reports.iter().map(|r| r.shard_mismatches).sum();
    let meta_issues: usize = s.reports.iter().map(|r| r.meta_issues.len()).sum();
    let errors: usize = s.reports.iter().filter(|r| r.error.is_some()).count();
    out.push_str(&format!("sort violations:  {sort_violations}\n"));
    out.push_str(&format!("shard mismatches: {shard_mismatches}\n"));
    out.push_str(&format!("meta issues:      {meta_issues}\n"));
    out.push_str(&format!("shard errors:     {errors}\n"));
    for r in &s.reports {
        if !r.is_ok() {
            out.push_str(&format!("--- shard {:02} problems ---\n", r.shard));
            if let Some(e) = &r.error {
                out.push_str(&format!("error: {e}\n"));
            }
            if r.invalid > 0 {
                out.push_str(&format!("invalid signatures: {}\n", r.invalid));
            }
            if r.sort_violations > 0 {
                out.push_str(&format!("sort violations: {}\n", r.sort_violations));
            }
            if r.shard_mismatches > 0 {
                out.push_str(&format!("shard mismatches: {}\n", r.shard_mismatches));
            }
            for issue in &r.meta_issues {
                out.push_str(&format!("meta: {issue}\n"));
            }
        }
    }
    out.push_str(&format!(
        "verdict:          {}\n",
        if s.is_ok() { "OK" } else { "FAILED" }
    ));
    out.push_str(&format!(
        "elapsed:          {:.1}s\n",
        s.elapsed.as_secs_f64()
    ));
    out
}

pub(crate) fn validate_schema(schema: &SchemaRef) -> Result<()> {
    let expected = arrow_schema();
    if schema.fields().len() != expected.fields().len() {
        bail!(
            "schema has {} fields, expected {}",
            schema.fields().len(),
            expected.fields().len()
        );
    }
    for (got, want) in schema.fields().iter().zip(expected.fields().iter()) {
        if got.name() != want.name() {
            bail!(
                "schema field name mismatch: got '{}', expected '{}'",
                got.name(),
                want.name()
            );
        }
        if got.data_type() != want.data_type() {
            bail!(
                "schema field '{}' has type {:?}, expected {:?}",
                got.name(),
                got.data_type(),
                want.data_type()
            );
        }
        if got.is_nullable() {
            bail!(
                "schema field '{}' is nullable, expected non-null",
                got.name()
            );
        }
    }
    Ok(())
}

fn downcast<'a, T: 'static>(batch: &'a RecordBatch, index: usize, name: &str) -> Result<&'a T> {
    batch
        .column(index)
        .as_any()
        .downcast_ref::<T>()
        .ok_or_else(|| anyhow!("column {index} ('{name}') has unexpected array type"))
}

/// Decode one batch into `Record`s (only valid for the schema we write).
pub(crate) fn batch_records(batch: &RecordBatch) -> Result<Vec<Record>> {
    let pubkey = downcast::<FixedSizeBinaryArray>(batch, 0, "pubkey")?;
    let sig = downcast::<FixedSizeBinaryArray>(batch, 1, "sig")?;
    let sighash_e = downcast::<FixedSizeBinaryArray>(batch, 2, "sighash_e")?;
    let sighash_type = downcast::<UInt8Array>(batch, 3, "sighash_type")?;
    let txid = downcast::<FixedSizeBinaryArray>(batch, 4, "txid")?;
    let input_index = downcast::<UInt32Array>(batch, 5, "input_index")?;
    let height = downcast::<UInt32Array>(batch, 6, "height")?;
    let block_time = downcast::<Int64Array>(batch, 7, "block_time")?;
    let is_keypath = downcast::<BooleanArray>(batch, 8, "is_keypath")?;
    let shard = downcast::<UInt16Array>(batch, 9, "shard")?;
    let n = batch.num_rows();
    let mut records = Vec::with_capacity(n);
    for i in 0..n {
        if pubkey.value(i).len() != 32
            || sig.value(i).len() != 64
            || sighash_e.value(i).len() != 32
            || txid.value(i).len() != 32
        {
            bail!("row {i}: unexpected fixed-size binary column length");
        }
        records.push(Record {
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
    Ok(records)
}

struct ComputedStats {
    record_count: u64,
    unique_pubkey_count: u64,
    height_min: Option<u32>,
    height_max: Option<u32>,
    histogram: BTreeMap<u64, u64>,
    current_pubkey: Option<[u8; 32]>,
    current_key_count: u64,
}

impl ComputedStats {
    fn new() -> Self {
        Self {
            record_count: 0,
            unique_pubkey_count: 0,
            height_min: None,
            height_max: None,
            histogram: BTreeMap::new(),
            current_pubkey: None,
            current_key_count: 0,
        }
    }

    fn push(&mut self, r: &Record) {
        self.record_count += 1;
        self.height_min = Some(match self.height_min {
            Some(h) => h.min(r.height),
            None => r.height,
        });
        self.height_max = Some(match self.height_max {
            Some(h) => h.max(r.height),
            None => r.height,
        });
        match self.current_pubkey {
            Some(pk) if pk == r.pubkey => self.current_key_count += 1,
            Some(_) => {
                *self.histogram.entry(self.current_key_count).or_insert(0) += 1;
                self.unique_pubkey_count += 1;
                self.current_pubkey = Some(r.pubkey);
                self.current_key_count = 1;
            }
            None => {
                self.current_pubkey = Some(r.pubkey);
                self.unique_pubkey_count += 1;
                self.current_key_count = 1;
            }
        }
    }

    fn finish(mut self) -> ShardMeta {
        if self.current_pubkey.is_some() {
            *self.histogram.entry(self.current_key_count).or_insert(0) += 1;
        }
        ShardMeta {
            shard: 0,
            record_count: self.record_count,
            unique_pubkey_count: self.unique_pubkey_count,
            height_min: self.height_min,
            height_max: self.height_max,
            signatures_per_key_histogram: self.histogram,
        }
    }
}

fn compare_meta(shard: u16, in_dir: &Path, computed: &ShardMeta, issues: &mut Vec<String>) {
    let path = in_dir.join(meta_file_name(shard));
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            issues.push(format!("cannot read {}: {e}", path.display()));
            return;
        }
    };
    let meta: ShardMeta = match serde_json::from_slice(&bytes) {
        Ok(m) => m,
        Err(e) => {
            issues.push(format!("cannot parse {}: {e}", path.display()));
            return;
        }
    };
    if meta.shard != shard {
        issues.push(format!(
            "meta shard is {}, file is shard {shard}",
            meta.shard
        ));
    }
    if meta.record_count != computed.record_count {
        issues.push(format!(
            "record_count mismatch: meta={}, records={}",
            meta.record_count, computed.record_count
        ));
    }
    if meta.unique_pubkey_count != computed.unique_pubkey_count {
        issues.push(format!(
            "unique_pubkey_count mismatch: meta={}, computed={}",
            meta.unique_pubkey_count, computed.unique_pubkey_count
        ));
    }
    if meta.height_min != computed.height_min || meta.height_max != computed.height_max {
        issues.push(format!(
            "height range mismatch: meta={:?}..={:?}, computed={:?}..={:?}",
            meta.height_min, meta.height_max, computed.height_min, computed.height_max
        ));
    }
    if meta.signatures_per_key_histogram != computed.signatures_per_key_histogram {
        issues.push(format!(
            "signatures_per_key_histogram mismatch: meta={:?}, computed={:?}",
            meta.signatures_per_key_histogram, computed.signatures_per_key_histogram
        ));
    }
}

fn count_invalid_signatures(secp: &Secp256k1<VerifyOnly>, shard: u16, records: &[Record]) -> u64 {
    let mut invalid = 0;
    let mut current_key = None;
    let mut parsed_key = None;
    for record in records {
        if current_key != Some(record.pubkey) {
            current_key = Some(record.pubkey);
            parsed_key = XOnlyPublicKey::from_slice(&record.pubkey).ok();
        }
        if !parsed_key
            .as_ref()
            .is_some_and(|key| verify_bip340_with_key(secp, key, &record.sig, &record.sighash_e))
        {
            invalid += 1;
            warn!(
                target: "taproot_audit::invalid",
                "fastcheck: invalid BIP340 signature: shard={shard} height={} txid={} input={} sighash_type={:#04x}",
                record.height,
                crate::extract::txid_display(&record.txid),
                record.input_index,
                record.sighash_type
            );
        }
    }
    invalid
}

/// Verify one shard file on the calling thread.
pub fn verify_shard(in_dir: &Path, shard: u16, total_shards: u16, check_meta: bool) -> ShardReport {
    verify_shard_impl(in_dir, shard, total_shards, check_meta, false)
}

fn verify_shard_impl(
    in_dir: &Path,
    shard: u16,
    total_shards: u16,
    check_meta: bool,
    parallel_signatures: bool,
) -> ShardReport {
    let mut report = ShardReport {
        shard,
        ..ShardReport::default()
    };
    if total_shards == 0 {
        report.error = Some("shard count must be positive".to_owned());
        return report;
    }
    let path = in_dir.join(shard_file_name(shard));
    let file = match File::open(&path) {
        Ok(f) => f,
        Err(e) => {
            report.error = Some(format!("cannot open {}: {e}", path.display()));
            return report;
        }
    };
    let builder = match ParquetRecordBatchReaderBuilder::try_new(file) {
        Ok(b) => b,
        Err(e) => {
            report.error = Some(format!("cannot read Parquet {}: {e}", path.display()));
            return report;
        }
    };
    let schema = builder.schema().clone();
    if let Err(e) = validate_schema(&schema) {
        report.error = Some(format!("schema error in {}: {e:#}", path.display()));
        return report;
    }
    let reader = match builder.with_batch_size(VERIFY_BATCH_SIZE).build() {
        Ok(r) => r,
        Err(e) => {
            report.error = Some(format!("cannot build reader for {}: {e}", path.display()));
            return report;
        }
    };

    let secp = Secp256k1::<VerifyOnly>::verification_only();
    let mut stats = ComputedStats::new();
    let mut prev_key: Option<([u8; 32], u32, [u8; 32], u32)> = None;
    let mut expected_shard = 0;

    for batch in reader {
        let batch = match batch {
            Ok(b) => b,
            Err(e) => {
                report.error = Some(format!("error reading {}: {e}", path.display()));
                return report;
            }
        };
        let records = match batch_records(&batch) {
            Ok(r) => r,
            Err(e) => {
                report.error = Some(format!("error decoding {}: {e:#}", path.display()));
                return report;
            }
        };
        let invalid = if parallel_signatures && records.len() > SIGNATURES_PER_TASK {
            records
                .par_chunks(SIGNATURES_PER_TASK)
                .map(|chunk| count_invalid_signatures(&secp, shard, chunk))
                .sum()
        } else {
            count_invalid_signatures(&secp, shard, &records)
        };
        report.records += records.len() as u64;
        report.invalid += invalid;
        report.valid += records.len() as u64 - invalid;

        for record in &records {
            let key = record.sort_key();
            if prev_key.is_none_or(|prev| prev.0 != record.pubkey) {
                expected_shard = shard_for_pubkey(&record.pubkey, total_shards);
            }
            if let Some(prev) = prev_key {
                if key < prev {
                    report.sort_violations += 1;
                    if report.sort_violations <= 5 {
                        warn!(
                            "sort violation in shard {shard}: height={} input={} txid={}",
                            record.height,
                            record.input_index,
                            crate::extract::txid_display(&record.txid)
                        );
                    }
                }
            }
            prev_key = Some(key);

            if record.shard != shard || expected_shard != shard {
                report.shard_mismatches += 1;
                if report.shard_mismatches <= 5 {
                    warn!(
                        "shard mismatch in shard {shard}: stored shard={} expected shard={expected_shard} height={} txid={}",
                        record.shard,
                        record.height,
                        crate::extract::txid_display(&record.txid)
                    );
                }
            }

            if !record.is_keypath {
                report.non_keypath += 1;
            }

            if check_meta {
                stats.push(record);
            }
        }
    }

    if check_meta {
        let computed = stats.finish();
        compare_meta(shard, in_dir, &computed, &mut report.meta_issues);
    }
    report
}

fn discover_shards(in_dir: &Path, expected: Option<u16>) -> Result<Vec<u16>> {
    if expected == Some(0) {
        bail!("--shards must be at least 1");
    }
    let mut indices = Vec::new();
    for entry in std::fs::read_dir(in_dir)
        .with_context(|| format!("listing input directory {}", in_dir.display()))?
    {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if let Some(rest) = name
            .strip_prefix("shard_")
            .and_then(|s| s.strip_suffix(".parquet"))
        {
            if let Ok(index) = rest.parse::<u16>() {
                if name != shard_file_name(index) {
                    bail!("unexpected shard filename '{name}' in {}", in_dir.display());
                }
                if let Some(count) = expected.filter(|&count| index >= count) {
                    bail!(
                        "unexpected shard {index} in {} with --shards {count}",
                        in_dir.display()
                    );
                }
                indices.push(index);
            }
        }
    }
    if let Some(n) = expected {
        // Missing files are reported by the per-shard checks.
        return Ok((0..n).collect());
    }
    indices.sort_unstable();
    indices.dedup();
    if indices.is_empty() {
        bail!(
            "no shard_*.parquet files found in {}; run taproot-scan first or pass --shards",
            in_dir.display()
        );
    }
    let max = *indices.last().unwrap();
    let expected_set: Vec<u16> = (0..=max).collect();
    if indices != expected_set {
        bail!(
            "shard files in {} are not contiguous starting at 0: found {:?}",
            in_dir.display(),
            indices
        );
    }
    Ok(expected_set)
}

/// Verify all shards in `in_dir`, sharing workers across shards and large batches.
pub fn verify_dir(opts: &FastcheckOptions) -> Result<FastcheckSummary> {
    let started = Instant::now();
    let shard_indices = discover_shards(&opts.in_dir, opts.shards)?;
    let total_shards = match opts.shards {
        Some(n) => n,
        None => shard_indices.len() as u16,
    };
    if u16::try_from(shard_indices.len()).is_err() {
        bail!("too many shards");
    }
    info!(
        "fastcheck: verifying {} shard(s) in {} ({} threads)",
        shard_indices.len(),
        opts.in_dir.display(),
        if opts.threads == 0 {
            "all".to_string()
        } else {
            opts.threads.to_string()
        }
    );
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(opts.threads)
        .thread_name(|i| format!("taproot-fastcheck-{i}"))
        .build()
        .context("building worker thread pool")?;
    let in_dir = opts.in_dir.clone();
    let mut reports = pool.install(|| {
        shard_indices
            .par_iter()
            .map(|&shard| {
                let report = verify_shard_impl(&in_dir, shard, total_shards, opts.check_meta, opts.threads != 1);
                if report.is_ok() {
                    info!(
                        "shard {shard:02}: records={} valid={} OK",
                        report.records, report.valid
                    );
                } else if report.error.is_none() {
                    info!(
                        "shard {shard:02}: records={} valid={} invalid={} sort_violations={} shard_mismatches={} meta_issues={} FAILED",
                        report.records,
                        report.valid,
                        report.invalid,
                        report.sort_violations,
                        report.shard_mismatches,
                        report.meta_issues.len()
                    );
                }
                report
            })
            .collect::<Vec<_>>()
    });
    reports.sort_by_key(|r| r.shard);
    Ok(FastcheckSummary {
        in_dir: opts.in_dir.clone(),
        shards: total_shards,
        reports,
        elapsed: started.elapsed(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extract::{compute_keypath_sighash, extract_transaction};
    use crate::output::{cleanup_runs, merge_shard, prepare_out_dir, RunWriter, RUN_DIR_NAME};
    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::Hash as _;
    use bitcoin::secp256k1::{Keypair, Message};
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
    use std::fs;

    /// Produce a genuinely valid key-path record by signing a tiny transaction.
    fn signed_record(secret: [u8; 32], height: u32, shards: u16) -> Record {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_seckey_slice(&secp, &secret).unwrap();
        let (xonly, _) = keypair.x_only_public_key();
        let pubkey = xonly.serialize();
        let mut script = vec![0x51, 0x20];
        script.extend_from_slice(&pubkey);
        let prevout = TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: ScriptBuf::from_bytes(script),
        };
        let mut out_script = vec![0x51, 0x20];
        out_script.extend_from_slice(&[0x99; 32]);
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([0x11; 32]),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: ScriptBuf::from_bytes(out_script),
            }],
        };
        let prevouts = vec![prevout];
        let sighash = compute_keypath_sighash(&tx, &prevouts, 0, 0x00, None).unwrap();
        let sig = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(sighash), &keypair)
            .serialize();
        tx.input[0].witness = Witness::from_slice(&[sig.to_vec()]);
        let (records, _) = extract_transaction(
            &Secp256k1::verification_only(),
            &tx,
            &prevouts,
            height,
            1_700_000_000,
            shards,
        )
        .unwrap();
        assert_eq!(records.len(), 1);
        records.into_iter().next().unwrap()
    }

    /// Write raw run files with explicit (run_shard, record) placement, then merge.
    fn write_raw_runs(out_dir: &Path, shards: u16, records: &[(u16, &Record)]) {
        prepare_out_dir(out_dir).unwrap();
        let run_dir = out_dir.join(RUN_DIR_NAME);
        let _writer = RunWriter::new(&run_dir).unwrap();
        for (run_shard, r) in records {
            let path = run_dir.join(format!("s{run_shard:02}_000000.run"));
            let mut existing = fs::read(&path).unwrap_or_default();
            existing.extend_from_slice(&r.to_bytes());
            fs::write(&path, existing).unwrap();
        }
        for shard in 0..shards {
            merge_shard(&run_dir, out_dir, shard).unwrap();
        }
        cleanup_runs(&run_dir).unwrap();
    }

    /// Write records correctly using the production RunWriter + merge path.
    fn write_shards(out_dir: &Path, shards: u16, records: &[Record]) {
        prepare_out_dir(out_dir).unwrap();
        let run_dir = out_dir.join(RUN_DIR_NAME);
        let writer = RunWriter::new(&run_dir).unwrap();
        let mut chunk = records.to_vec();
        writer.write_chunk(0, &mut chunk).unwrap();
        for shard in 0..shards {
            merge_shard(&run_dir, out_dir, shard).unwrap();
        }
        cleanup_runs(&run_dir).unwrap();
    }

    #[test]
    fn verify_reports_all_good_shards_as_ok() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path();
        let shards = 3u16;
        let recs = vec![
            signed_record([11; 32], 100, shards),
            signed_record([11; 32], 101, shards),
            signed_record([12; 32], 102, shards),
            signed_record([13; 32], 50, shards),
        ];
        write_shards(out, shards, &recs);
        // Auto-detect shard count from the files on disk.
        let opts = FastcheckOptions {
            in_dir: out.to_path_buf(),
            shards: None,
            threads: 2,
            check_meta: true,
        };
        let summary = verify_dir(&opts).unwrap();
        assert_eq!(summary.reports.len(), 3);
        assert_eq!(summary.shards, 3);
        assert_eq!(summary.total_records(), 4);
        assert_eq!(summary.total_valid(), 4);
        assert_eq!(summary.total_invalid(), 0);
        assert!(summary.is_ok(), "{}", format_fastcheck_summary(&summary));
        for r in &summary.reports {
            assert_eq!(r.sort_violations, 0);
            assert_eq!(r.shard_mismatches, 0);
            assert!(r.meta_issues.is_empty(), "meta issues: {:?}", r.meta_issues);
            assert!(r.error.is_none());
        }
        let text = format_fastcheck_summary(&summary);
        assert!(text.contains("all BIP340 checks passed"));
        assert!(text.contains("verdict:          OK"));
    }

    #[test]
    fn verify_detects_invalid_signature() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path();
        let shards = 2u16;
        let valid = signed_record([21; 32], 200, shards);
        let mut bad = signed_record([22; 32], 201, shards);
        bad.sig[3] ^= 0x40;
        write_shards(out, shards, &[valid, bad]);
        let opts = FastcheckOptions {
            in_dir: out.to_path_buf(),
            shards: Some(shards),
            threads: 2,
            check_meta: true,
        };
        let summary = verify_dir(&opts).unwrap();
        assert_eq!(summary.total_records(), 2);
        assert_eq!(summary.total_valid(), 1);
        assert_eq!(summary.total_invalid(), 1);
        assert!(!summary.is_ok());
        // Meta reflects stored records, so only the signature check fails.
        for r in &summary.reports {
            assert!(r.meta_issues.is_empty(), "meta issues: {:?}", r.meta_issues);
            assert_eq!(r.sort_violations, 0);
            assert_eq!(r.shard_mismatches, 0);
        }
        let text = format_fastcheck_summary(&summary);
        assert!(text.contains("1 INVALID"));
        assert!(text.contains("verdict:          FAILED"));
    }

    #[test]
    fn parallel_verification_checks_all_rows_in_one_shard() {
        let tmp = tempfile::tempdir().unwrap();
        let record = signed_record([21; 32], 0, 1);
        let mut records: Vec<_> = (0..=SIGNATURES_PER_TASK)
            .map(|height| Record {
                height: height as u32,
                ..record
            })
            .collect();
        records[SIGNATURES_PER_TASK - 1].sig[3] ^= 0x40;
        records[SIGNATURES_PER_TASK].sig[3] ^= 0x40;
        write_shards(tmp.path(), 1, &records);

        let opts = FastcheckOptions {
            in_dir: tmp.path().to_path_buf(),
            shards: Some(1),
            threads: 2,
            check_meta: true,
        };
        let summary = verify_dir(&opts).unwrap();
        assert_eq!(summary.total_records(), records.len() as u64);
        assert_eq!(summary.total_valid(), records.len() as u64 - 2);
        assert_eq!(summary.total_invalid(), 2);
        assert!(summary.reports[0].meta_issues.is_empty());
        assert_eq!(summary.reports[0].sort_violations, 0);
    }

    #[test]
    fn explicit_shard_count_rejects_extra_shards() {
        let tmp = tempfile::tempdir().unwrap();
        write_shards(tmp.path(), 2, &[]);
        let err = discover_shards(tmp.path(), Some(1)).unwrap_err();
        assert!(err.to_string().contains("unexpected shard 1"));
    }

    #[test]
    fn verify_detects_meta_tampering_and_shard_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path();
        let shards = 2u16;
        let rec = signed_record([31; 32], 50, shards);
        let correct_shard = rec.shard;
        let wrong_shard = 1 - correct_shard;
        // Place the record in the wrong shard's run file.
        write_raw_runs(out, shards, &[(wrong_shard, &rec)]);

        // Tamper the meta of the file we wrote.
        let meta_path = out.join(meta_file_name(wrong_shard));
        let mut meta: ShardMeta = serde_json::from_slice(&fs::read(&meta_path).unwrap()).unwrap();
        meta.record_count += 5;
        fs::write(&meta_path, serde_json::to_vec(&meta).unwrap()).unwrap();
        // Remove the other shard's meta file to exercise missing-meta detection.
        fs::remove_file(out.join(meta_file_name(correct_shard))).unwrap();

        let opts = FastcheckOptions {
            in_dir: out.to_path_buf(),
            shards: Some(shards),
            threads: 1,
            check_meta: true,
        };
        let summary = verify_dir(&opts).unwrap();
        let rw = &summary.reports[usize::from(wrong_shard)];
        assert!(!rw.meta_issues.is_empty());
        assert!(rw.meta_issues.iter().any(|m| m.contains("record_count")));
        assert_eq!(rw.shard_mismatches, 1);
        assert_eq!(rw.records, 1);
        assert_eq!(rw.valid, 1);
        // The other shard file exists (empty) but has no meta file.
        let ro = &summary.reports[usize::from(correct_shard)];
        assert!(ro.meta_issues.iter().any(|m| m.contains("cannot read")));
        assert_eq!(ro.shard_mismatches, 0);
        assert!(!summary.is_ok());

        // With --no-meta only signature/shard checks remain.
        let opts2 = FastcheckOptions {
            check_meta: false,
            ..opts.clone()
        };
        let summary2 = verify_dir(&opts2).unwrap();
        assert!(summary2.reports.iter().all(|r| r.meta_issues.is_empty()));
        assert_eq!(
            summary2.reports[usize::from(wrong_shard)].shard_mismatches,
            1
        );
        assert_eq!(summary2.reports[usize::from(correct_shard)].error, None);
    }

    #[test]
    fn discover_requires_contiguous_shards() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path();
        fs::write(out.join("shard_00.parquet"), b"x").unwrap();
        fs::write(out.join("shard_02.parquet"), b"x").unwrap();
        assert!(discover_shards(out, None).is_err());
        fs::remove_file(out.join("shard_02.parquet")).unwrap();
        fs::write(out.join("shard_01.parquet"), b"x").unwrap();
        assert_eq!(discover_shards(out, None).unwrap(), vec![0, 1]);
        assert_eq!(discover_shards(out, Some(4)).unwrap(), vec![0, 1, 2, 3]);
        assert!(discover_shards(out, Some(0)).is_err());
    }
}
