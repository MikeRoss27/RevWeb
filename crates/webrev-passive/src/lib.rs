//! Offline inspection of explicitly supplied local files (ARCH-12).
//!
//! The logic lives here, not in the binary, so it is unit-testable and
//! runs the exact same extraction path as the pipeline: the default
//! registry per input, then the generic cross-input batch pass
//! (ARCH-7) over all files of the invocation, so cross-module DOM-XSS
//! linking sees the same module set a scan would. Findings are
//! redacted and secret plaintext is stripped before they leave, as
//! before.

use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use url::Url;
use webrev_core::{Finding, Mission, Scope};
use webrev_extract::{ContentKind, ExtractInput, ExtractorRegistry};
use webrev_report::{SessionReport, Summary};

/// Per-file size bound for offline inspection.
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// The passive edition's JSON document.
#[derive(Debug, Serialize)]
pub struct OfflineReport {
    pub edition: &'static str,
    pub version: &'static str,
    pub files: Vec<FileReport>,
}

/// One inspected file: its findings (redacted, plaintext stripped)
/// and their summary. Cross-module batch findings are attributed to
/// the file their provenance names.
#[derive(Debug, Serialize)]
pub struct FileReport {
    pub path: String,
    pub summary: Summary,
    pub findings: Vec<Finding>,
}

/// Inspect every file with the default registry, as one session so
/// the batch pass can link across files.
///
/// # Errors
///
/// Fails on the first unreadable or unsupported file, naming it.
pub fn analyze_files(paths: &[PathBuf]) -> Result<OfflineReport> {
    let registry = ExtractorRegistry::with_defaults();
    let mission = Mission::new("offline inspection", Scope::default(), vec![]);
    let mut inputs = Vec::with_capacity(paths.len());
    for path in paths {
        let input = read_input(mission.id, path)
            .with_context(|| format!("could not inspect {}", path.display()))?;
        inputs.push((path.to_string_lossy().into_owned(), input));
    }
    Ok(OfflineReport {
        edition: "passive",
        version: env!("CARGO_PKG_VERSION"),
        files: analyze_inputs(&registry, &mission, inputs),
    })
}

/// The pure core: per-input extraction, then the batch pass, then
/// plaintext stripping + redaction per file. `inputs` are
/// `(display path, content)` pairs of one session.
#[must_use]
pub fn analyze_inputs(
    registry: &ExtractorRegistry,
    mission: &Mission,
    inputs: Vec<(String, ExtractInput)>,
) -> Vec<FileReport> {
    let mut batch = registry.batch_collector();
    let mut per_file: Vec<(String, Option<String>, Vec<Finding>)> =
        Vec::with_capacity(inputs.len());
    for (path, input) in inputs {
        let url = input.url.clone();
        let findings = registry.run(&input);
        registry.retain_for_batch(&mut batch, input);
        per_file.push((path, url, findings));
    }
    // Batch findings belong to the file their provenance location
    // names; an unattributable one goes to the first file rather
    // than being dropped silently.
    for finding in registry.run_batch(&batch).findings {
        let location = finding.provenance.location.clone();
        let target = per_file
            .iter()
            .position(|(_, url, _)| url.is_some() && *url == location)
            .unwrap_or(0);
        if let Some((_, _, findings)) = per_file.get_mut(target) {
            findings.push(finding);
        }
    }
    per_file
        .into_iter()
        .map(|(path, _, mut findings)| {
            for finding in &mut findings {
                finding.plaintext = None;
            }
            let report = SessionReport::build(mission.clone(), findings, vec![]).redacted();
            FileReport {
                path,
                summary: report.summary,
                findings: report.findings,
            }
        })
        .collect()
}

/// Read one local file into an [`ExtractInput`], enforcing the
/// extension allow-list and the size bound. No network access.
fn read_input(session_id: webrev_core::SessionId, path: &Path) -> Result<ExtractInput> {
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

    let location = Url::from_file_path(&canonical)
        .ok()
        .map(|url| url.to_string());
    Ok(match kind {
        ContentKind::Wasm => ExtractInput::new(session_id, location, kind, "").with_bytes(bytes),
        _ => ExtractInput::new(
            session_id,
            location,
            kind,
            String::from_utf8(bytes).context("expected UTF-8 text")?,
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mission() -> Mission {
        Mission::new("offline inspection", Scope::default(), vec![])
    }

    fn js(mission: &Mission, name: &str, body: &str) -> (String, ExtractInput) {
        (
            name.to_owned(),
            ExtractInput::new(
                mission.id,
                Some(format!("file:///tmp/{name}")),
                ContentKind::JavaScript,
                body,
            ),
        )
    }

    #[test]
    fn empty_input_yields_no_files() {
        let registry = ExtractorRegistry::with_defaults();
        assert!(analyze_inputs(&registry, &mission(), vec![]).is_empty());
    }

    #[test]
    fn benign_file_yields_no_secret_and_summary_matches() {
        let registry = ExtractorRegistry::with_defaults();
        let m = mission();
        let files = analyze_inputs(
            &registry,
            &m,
            vec![js(&m, "app.js", "const x = 1; console.log(x);")],
        );
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "app.js");
        assert_eq!(files[0].summary.total, files[0].findings.len());
        assert!(files[0].findings.iter().all(|f| f.plaintext.is_none()));
    }

    #[test]
    fn endpoint_is_extracted_like_the_pipeline() {
        let registry = ExtractorRegistry::with_defaults();
        let m = mission();
        let files = analyze_inputs(
            &registry,
            &m,
            vec![js(&m, "app.js", "fetch('/api/users');")],
        );
        assert!(
            files[0]
                .findings
                .iter()
                .any(|f| f.value.contains("/api/users")),
            "findings: {:?}",
            files[0]
                .findings
                .iter()
                .map(|f| &f.value)
                .collect::<Vec<_>>()
        );
    }

    /// ARCH-7/12: two files that only link cross-module produce the
    /// batch finding in passive too, attributed to the importing file.
    #[test]
    fn cross_module_batch_finding_is_attributed() {
        let registry = ExtractorRegistry::with_defaults();
        let m = mission();
        let files = analyze_inputs(
            &registry,
            &m,
            vec![
                js(
                    &m,
                    "sink.js",
                    "export function render(v) { document.body.innerHTML = v; }",
                ),
                js(
                    &m,
                    "main.js",
                    "import { render } from './sink.js'; render(location.hash);",
                ),
            ],
        );
        let batch: Vec<_> = files
            .iter()
            .flat_map(|f| f.findings.iter().map(move |x| (f.path.as_str(), x)))
            .filter(|(_, f)| f.detectors.iter().any(|d| d == "dom-sinks-modules"))
            .collect();
        assert_eq!(batch.len(), 1, "files: {files:?}");
        assert_eq!(batch[0].0, "main.js");
    }

    #[test]
    fn unsupported_extension_is_an_error() {
        let dir = std::env::temp_dir();
        let path = dir.join("webrev-passive-test-unsupported.txt");
        std::fs::write(&path, "x").unwrap();
        let err = analyze_files(std::slice::from_ref(&path)).unwrap_err();
        assert!(format!("{err:#}").contains("unsupported"), "{err:#}");
        let _ = std::fs::remove_file(path);
    }
}
