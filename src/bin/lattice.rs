//! `taproot-lattice`: zero- and common-suffix nonce HNP attack over existing
//! shards.
//!
//! Reads Parquet records only and writes verified recovered keys to local
//! JSONL. No network, transaction, signing, or publishing path is present.

use clap::{Parser, ValueEnum};
use std::io::Write;
use std::path::PathBuf;
use taproot_audit::lattice::{
    format_lattice_summary, run_lattice, LatticeOptions, DEFAULT_X_CALIB,
};

#[derive(Clone, Copy, Debug, ValueEnum)]
enum LogLevelArg {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl LogLevelArg {
    fn filter(self) -> log::LevelFilter {
        match self {
            Self::Error => log::LevelFilter::Error,
            Self::Warn => log::LevelFilter::Warn,
            Self::Info => log::LevelFilter::Info,
            Self::Debug => log::LevelFilter::Debug,
            Self::Trace => log::LevelFilter::Trace,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "taproot-lattice",
    version,
    about = "Recover zero- and common-suffix nonces with the Section III-C HNP/BKZ attack"
)]
struct Args {
    /// A single Parquet shard or a directory of shard_*.parquet files.
    #[arg(long = "in", value_name = "PATH", default_value = "./out/parquet")]
    input: PathBuf,

    /// Append verified recoveries to this local JSONL file.
    #[arg(
        long = "out-jsonl",
        value_name = "PATH",
        default_value = "./out/found_lattice.jsonl"
    )]
    out_jsonl: PathBuf,

    /// Comma-separated zero-suffix bias sizes to try.
    #[arg(
        long = "bias-bits",
        value_name = "BITS",
        value_delimiter = ',',
        default_value = "6,7,8"
    )]
    bias_bits: Vec<u32>,

    /// Comma-separated fixed low-bit patterns for common-suffix attacks
    /// (binary strings; width is the string length; default 000001).
    #[arg(
        long = "bias-suffix",
        value_name = "BITS",
        value_delimiter = ',',
        default_value = "000001"
    )]
    bias_suffixes: Vec<String>,

    /// BKZ block size (the specification uses 20).
    #[arg(long = "bkz-block-size", value_name = "N", default_value_t = 20)]
    bkz_block_size: usize,

    /// Use disjoint windows [0,m), [m,2m), ...; false attacks only 0..m.
    #[arg(
        long = "stepping",
        value_name = "BOOL",
        default_value_t = true,
        action = clap::ArgAction::Set
    )]
    stepping: bool,

    /// Worker threads (omit to use all available cores).
    #[arg(long, value_name = "N")]
    threads: Option<usize>,

    /// Checkpoint path for long runs.
    #[arg(
        long = "checkpoint",
        value_name = "PATH",
        default_value = "./progress.json"
    )]
    checkpoint: PathBuf,

    /// Continue from the checkpoint and append to an existing JSONL file.
    #[arg(long)]
    resume: bool,

    /// Calibration subtracted in m=ceil(log2(n)/(b-x_calib)); derived from
    /// the paper's m_min=52 at 6 bits (52/44/37 for 6/7/8 bits).
    #[arg(long = "x-calib", value_name = "X", default_value_t = DEFAULT_X_CALIB)]
    x_calib: f64,

    /// Deprecated compatibility option; disjoint windows are not capped.
    #[arg(
        long = "max-windows",
        value_name = "N",
        default_value_t = 4096,
        hide = true
    )]
    max_windows: usize,

    /// Reduction tours per lattice attack (default: 5).
    #[arg(long = "bkz-tours", value_name = "N", default_value_t = 8, hide = true)]
    bkz_tours: usize,

    /// Enumeration node cap per BKZ block (default: 2000000).
    #[arg(
        long = "max-nodes",
        value_name = "N",
        default_value_t = 2_000_000,
        hide = true
    )]
    max_nodes: u64,

    /// Logging verbosity: error, warn, info, debug, or trace (default: info).
    /// Use debug to see every window, BKZ tour, and vector insertion; trace
    /// also logs each enumerated BKZ block.
    #[arg(
        long = "log-level",
        value_enum,
        value_name = "LEVEL",
        default_value = "info"
    )]
    log_level: LogLevelArg,
}

fn init_logging(level: LogLevelArg) {
    let mut builder = env_logger::Builder::new();
    builder.filter_level(level.filter());
    builder.target(env_logger::Target::Stderr);
    builder.format(|buf, record| {
        let thread = std::thread::current();
        let thread_name = thread.name().unwrap_or("main");
        writeln!(
            buf,
            "[{} {:>5} {}] {}",
            buf.timestamp_millis(),
            record.level(),
            thread_name,
            record.args()
        )
    });
    let _ = builder.try_init();
}

fn run(args: Args) -> anyhow::Result<()> {
    if args.threads == Some(0) {
        anyhow::bail!("--threads must be at least 1 (omit it to use all cores)");
    }
    if args.bkz_block_size < 2 {
        anyhow::bail!("--bkz-block-size must be at least 2");
    }
    if args.bkz_tours == 0 {
        anyhow::bail!("--bkz-tours must be at least 1");
    }
    if args.max_nodes == 0 {
        anyhow::bail!("--max-nodes must be at least 1");
    }
    if args.max_windows == 0 {
        anyhow::bail!("--max-windows must be at least 1");
    }
    let opts = LatticeOptions {
        input: args.input,
        out_jsonl: args.out_jsonl,
        bias_bits: args.bias_bits,
        bias_suffixes: args.bias_suffixes,
        bkz_block_size: args.bkz_block_size,
        stepping: args.stepping,
        threads: args.threads.unwrap_or(0),
        checkpoint: args.checkpoint,
        resume: args.resume,
        x_calib: args.x_calib,
        max_windows: args.max_windows,
        bkz_tours: args.bkz_tours,
        max_nodes: args.max_nodes,
    };
    let summary = run_lattice(&opts)?;
    print!("{}", format_lattice_summary(&summary));
    Ok(())
}

fn main() {
    let args = Args::parse();
    init_logging(args.log_level);
    match run(args) {
        Ok(()) => {}
        Err(err) => {
            eprintln!("taproot-lattice: error: {err:#}");
            std::process::exit(2);
        }
    }
}
