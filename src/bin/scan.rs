//! `taproot-scan`: extract, verify and shard Taproot key-path signatures.

use anyhow::{bail, Result};
use clap::Parser;
use log::warn;
use std::path::PathBuf;
use taproot_audit::rpc::RpcOptions;
use taproot_audit::scan::{format_summary, scan_rpc, ScanConfig};

#[derive(Parser, Debug)]
#[command(
    name = "taproot-scan",
    version,
    about = "Read-only extraction of verified BIP340 key-path Taproot signatures into pubkey-grouped Parquet shards"
)]
struct Args {
    /// Local bitcoind JSON-RPC URL (e.g. http://127.0.0.1:8332). Defaults to
    /// http://127.0.0.1:8332 when neither --bitcoind-url nor --blk-dir is given.
    #[arg(long, conflicts_with = "blk_dir")]
    bitcoind_url: Option<String>,

    /// Offline mode: Bitcoin Core blocks directory containing blk*.dat files.
    /// Uses an on-disk UTXO index built while replaying the chain from genesis.
    #[arg(long, conflicts_with = "bitcoind_url")]
    blk_dir: Option<PathBuf>,

    /// JSON-RPC user name (basic auth). May also be set via TAPROOT_RPC_USER.
    #[arg(long, env = "TAPROOT_RPC_USER")]
    rpc_user: Option<String>,

    /// JSON-RPC password (basic auth). May also be set via TAPROOT_RPC_PASS.
    #[arg(long, env = "TAPROOT_RPC_PASS")]
    rpc_pass: Option<String>,

    /// First block height to scan (inclusive).
    #[arg(long, default_value_t = 0)]
    start_height: u32,

    /// Last block height to scan (inclusive).
    #[arg(long, default_value_t = 962_840)]
    end_height: u32,

    /// Output directory for shard_XX.parquet and shard_XX.meta.json.
    #[arg(long, default_value = "./out/parquet")]
    out_dir: PathBuf,

    /// Number of pubkey shards to write.
    #[arg(long, default_value_t = 20)]
    shards: u16,

    /// Number of blocks per fetch/extract chunk (RPC mode). Bounds memory use.
    #[arg(long, default_value_t = 1000)]
    chunk_blocks: u32,

    /// Number of worker threads for RPC fetching (default: available cores).
    #[arg(long)]
    threads: Option<usize>,

    /// Per-request RPC timeout in seconds.
    #[arg(long, default_value_t = 600)]
    rpc_timeout_secs: u64,

    /// Maximum attempts per RPC call (transient errors are retried).
    #[arg(long, default_value_t = 6)]
    rpc_retries: u32,

    /// If the node tip is below --end-height, scan only up to the tip instead
    /// of failing.
    #[arg(long)]
    allow_partial: bool,

    /// blk-dir mode: path for the UTXO index database. Defaults to
    /// <out-dir>/.utxo-index.redb. Any existing database at this path is recreated.
    #[arg(long)]
    utxo_db: Option<PathBuf>,

    /// blk-dir mode: keep the UTXO index database after a successful scan.
    #[arg(long)]
    keep_utxo_db: bool,
}

fn init_logging() {
    let env = env_logger::Env::default().default_filter_or("info");
    let mut builder = env_logger::Builder::from_env(env);
    builder.target(env_logger::Target::Stderr);
    builder.format_timestamp_secs();
    let _ = builder.try_init();
}

fn run(args: Args) -> Result<()> {
    if args.shards == 0 {
        bail!("--shards must be at least 1");
    }
    if args.chunk_blocks == 0 {
        bail!("--chunk-blocks must be at least 1");
    }
    if args.start_height > args.end_height {
        bail!(
            "--start-height {} is greater than --end-height {}",
            args.start_height,
            args.end_height
        );
    }
    if let Some(threads) = args.threads {
        if threads == 0 {
            bail!("--threads must be at least 1 (omit it to use all cores)");
        }
    }

    let config = ScanConfig {
        start_height: args.start_height,
        end_height: args.end_height,
        shards: args.shards,
        out_dir: args.out_dir,
        chunk_blocks: args.chunk_blocks,
        threads: args.threads.unwrap_or(0),
    };

    let summary = if let Some(blk_dir) = &args.blk_dir {
        if args.rpc_user.is_some() || args.rpc_pass.is_some() {
            warn!("--rpc-user/--rpc-pass are ignored with --blk-dir");
        }
        let utxo_db = args
            .utxo_db
            .clone()
            .unwrap_or_else(|| config.out_dir.join(".utxo-index.redb"));
        taproot_audit::blkdir::scan_blk_dir(
            blk_dir,
            &utxo_db,
            args.keep_utxo_db,
            config,
            args.allow_partial,
        )?
    } else {
        let url = args
            .bitcoind_url
            .unwrap_or_else(|| "http://127.0.0.1:8332".to_string());
        let opts = RpcOptions {
            url,
            user: args.rpc_user,
            pass: args.rpc_pass,
            timeout_secs: args.rpc_timeout_secs,
            max_attempts: args.rpc_retries.max(1),
            retry_base_delay_ms: 250,
        };
        scan_rpc(opts, config, args.allow_partial)?
    };

    // Final summary goes to stdout; logs went to stderr.
    print!("{}", format_summary(&summary));
    Ok(())
}

fn main() {
    init_logging();
    let args = Args::parse();
    if let Err(err) = run(args) {
        eprintln!("taproot-scan: error: {err:#}");
        std::process::exit(1);
    }
}
