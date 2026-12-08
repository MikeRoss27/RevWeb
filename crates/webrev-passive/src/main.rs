//! Offline inspection of explicitly supplied local files.

use anyhow::{bail, Context, Result};
use clap::Parser;
use serde::Serialize;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use url::Url;
use webrev_core::{Finding, Mission, Scope};
use webrev_extract::{ContentKind, ExtractInput, ExtractorRegistry};
use webrev_report::{SessionReport, Summary};

const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Local HTML, JavaScript, JSON, source-map, or WebAssembly files
    #[arg(required = true, value_name = "FILE")]
    files: Vec<PathBuf>,
}

#[derive(Serialize)]
struct OfflineReport {
    edition: &'static str,
    version: &'static str,
    files: Vec<FileReport>,
}

#[derive(Serialize)]
struct FileReport {
    path: String,
    summary: Summary,
    findings: Vec<Finding>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let registry = ExtractorRegistry::with_defaults();
    let files = args
        .files
        .into_iter()
        .map(|path| {
            let result = analyze(&registry, &path)
                .with_context(|| format!("could not inspect {}", path.display()))?;
            Ok(FileReport {
                path: path.to_string_lossy().into_owned(),
                summary: result.summary,
                findings: result.findings,
            })
        })
        .collect::<Result<_>>()?;

    let mut out = io::stdout().lock();
    serde_json::to_writer_pretty(
        &mut out,
        &OfflineReport {
            edition: "passive",
            version: env!("CARGO_PKG_VERSION"),
            files,
        },
    )?;
    writeln!(out)?;
    Ok(())
}

fn analyze(registry: &ExtractorRegistry, path: &Path) -> Result<SessionReport> {
    let kind = match path
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("html" | "htm") => ContentKind::Html,
        Some("js" | "mjs" | "cjs") => ContentKind::JavaScript,
        Some("json" | "map") => ContentKind::Json,
        Some("wasm") => ContentKind::Wasm,
        _ => bail!("unsupported file extension"),
    };

    let canonical = path.canonicalize()?;
    if !canonical.metadata()?.is_file() {
        bail!("expected a regular file");
    }
    let file = File::open(&canonical)?;
    if file.metadata()?.len() > MAX_FILE_BYTES {
        bail!("file exceeds 16 MiB");
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        bail!("file exceeds 16 MiB");
    }

    let mission = Mission::new("offline inspection", Scope::default(), vec![]);
    let location = Url::from_file_path(&canonical)
        .ok()
        .map(|url| url.to_string());
    let input = match kind {
        ContentKind::Wasm => ExtractInput::new(mission.id, location, kind, "").with_bytes(bytes),
        _ => ExtractInput::new(
            mission.id,
            location,
            kind,
            String::from_utf8(bytes).context("expected UTF-8 text")?,
        ),
    };
    let mut findings = registry.run(&input);
    for finding in &mut findings {
        finding.plaintext = None;
    }
    Ok(SessionReport::build(mission, findings, vec![]).redacted())
}
