//! `taproot-fastcheck`: re-verify Parquet shards, or analyze them for weak
//! nonces and write verified key recoveries to append-only JSONL.

use clap::{Parser, ValueEnum};
use std::path::PathBuf;
use taproot_audit::recovery::{format_recovery_summary, run_recovery, RecoveryOptions, SmallKMode};
use taproot_audit::verify::{format_fastcheck_summary, verify_dir, FastcheckOptions};

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum SmallKModeArg {
    Auto,
    Off,
    Bsgs,
    Bloom,
}

impl From<SmallKModeArg> for SmallKMode {
    fn from(value: SmallKModeArg) -> Self {
        match value {
            SmallKModeArg::Auto => SmallKMode::Auto,
            SmallKModeArg::Off => SmallKMode::Off,
            SmallKModeArg::Bsgs => SmallKMode::Bsgs,
            SmallKModeArg::Bloom => SmallKMode::Bloom,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "taproot-fastcheck",
    version,
    about = "Re-verify Taproot signatures, or analyze shards for weak nonces and recover keys"
)]
struct Args {
    /// Directory containing shard_XX.parquet (and shard_XX.meta.json) files.
    #[arg(long = "in-dir", alias = "dir", default_value = "./out/parquet")]
    in_dir: PathBuf,

    /// Recovery input: a single Parquet file or a directory of shard_*.parquet.
    /// Requires --out-jsonl.
    #[arg(long = "in", value_name = "PATH", conflicts_with = "in_dir")]
    input: Option<PathBuf>,

    /// Append verified nonce findings to this JSONL file (recovery mode).
    #[arg(long = "out-jsonl", alias = "out", value_name = "PATH")]
    out_jsonl: Option<PathBuf>,

    /// Maximum number of key-path records to analyze in recovery mode.
    #[arg(long, value_name = "N")]
    limit: Option<usize>,

    /// Search nonces k < 2^BITS in recovery mode (default: 32).
    #[arg(long = "small-k-bits", value_name = "BITS")]
    small_k_bits: Option<u32>,

    /// Small-nonce strategy in recovery mode (default: auto).
    #[arg(long = "small-k-mode", value_enum, value_name = "MODE")]
    small_k_mode: Option<SmallKModeArg>,

    /// Skip re-verifying stored BIP340 signatures before analysis.
    #[arg(long = "no-verify-signatures")]
    no_verify_signatures: bool,

    /// Skip the low-priority k=Q_x and k=Q_y checks.
    #[arg(long = "no-pubkey-nonce")]
    no_pubkey_nonce: bool,

    /// Edge records per external-sort run in recovery mode (default: 1000000).
    #[arg(long = "edge-sort-chunk", value_name = "N")]
    edge_sort_chunk: Option<usize>,

    /// Expected number of shards (verification mode only; default: auto-detect).
    #[arg(long)]
    shards: Option<u16>,

    /// Worker threads (default: all available cores).
    #[arg(long)]
    threads: Option<usize>,

    /// Skip comparison against shard_XX.meta.json (verification mode only).
    #[arg(long)]
    no_meta: bool,
}

fn init_logging() {
    let env = env_logger::Env::default().default_filter_or("info");
    let mut builder = env_logger::Builder::from_env(env);
    builder.target(env_logger::Target::Stderr);
    builder.format_timestamp_secs();
    let _ = builder.try_init();
}

fn run(args: Args) -> anyhow::Result<bool> {
    if args.shards == Some(0) {
        anyhow::bail!("--shards must be at least 1");
    }
    if args.threads == Some(0) {
        anyhow::bail!("--threads must be at least 1 (omit it to use all cores)");
    }
    if args.edge_sort_chunk == Some(0) {
        anyhow::bail!("--edge-sort-chunk must be at least 1");
    }

    if let Some(out_jsonl) = args.out_jsonl {
        let input = args.input.unwrap_or(args.in_dir);
        let opts = RecoveryOptions {
            input,
            out_jsonl,
            threads: args.threads.unwrap_or(0),
            limit: args.limit,
            small_k_bits: args.small_k_bits.unwrap_or(32),
            small_k_mode: args.small_k_mode.unwrap_or(SmallKModeArg::Auto).into(),
            verify_signatures: !args.no_verify_signatures,
            include_pubkey_nonce: !args.no_pubkey_nonce,
            edge_sort_chunk: args.edge_sort_chunk.unwrap_or(1_000_000),
        };
        let summary = run_recovery(&opts)?;
        print!("{}", format_recovery_summary(&summary));
        return Ok(true);
    }

    if args.input.is_some() {
        anyhow::bail!("--in requires --out-jsonl (recovery mode)");
    }
    if args.limit.is_some()
        || args.small_k_bits.is_some()
        || args.small_k_mode.is_some()
        || args.no_verify_signatures
        || args.no_pubkey_nonce
        || args.edge_sort_chunk.is_some()
    {
        anyhow::bail!("recovery options require --out-jsonl");
    }

    let opts = FastcheckOptions {
        in_dir: args.in_dir,
        shards: args.shards,
        threads: args.threads.unwrap_or(0),
        check_meta: !args.no_meta,
    };
    let summary = verify_dir(&opts)?;
    print!("{}", format_fastcheck_summary(&summary));
    Ok(summary.is_ok())
}

fn main() {
    init_logging();
    let args = Args::parse();
    match run(args) {
        Ok(true) => {}
        Ok(false) => std::process::exit(1),
        Err(err) => {
            eprintln!("taproot-fastcheck: error: {err:#}");
            std::process::exit(2);
        }
    }
}
