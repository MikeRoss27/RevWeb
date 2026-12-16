//! `webrev-passive` binary: argument parsing only; the inspection
//! logic lives in the library (ARCH-12) so it is testable and shares
//! the pipeline's extraction path.

use anyhow::Result;
use clap::Parser;
use std::io::{self, Write};
use std::path::PathBuf;

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Local HTML, JavaScript, JSON, source-map, or WebAssembly files
    #[arg(required = true, value_name = "FILE")]
    files: Vec<PathBuf>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let report = webrev_passive::analyze_files(&args.files)?;
    let mut out = io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, &report)?;
    writeln!(out)?;
    Ok(())
}
