// crates/webrev-cli/src/commands/report.rs
//! `webrev report`: convert or filter an existing JSON report.

use crate::cli::{ConfidenceSel, ReportArgs, ScopeSel, SeveritySel};
use anyhow::Context;
use std::path::Path;
use webrev_core::{Confidence, Severity};
use webrev_report::{RenderOptions, ScopeFilter, SessionReport};

fn render_options(args: &ReportArgs) -> RenderOptions {
    RenderOptions {
        format: args.format.into(),
        scope: match args.scope {
            ScopeSel::All => ScopeFilter::All,
            ScopeSel::Internal => ScopeFilter::Internal,
            ScopeSel::External => ScopeFilter::External,
        },
        min_confidence: match args.min_confidence {
            ConfidenceSel::Low => Confidence::Low,
            ConfidenceSel::Medium => Confidence::Medium,
            ConfidenceSel::High => Confidence::High,
        },
        min_severity: match args.min_severity {
            SeveritySel::Info => Severity::Info,
            SeveritySel::Low => Severity::Low,
            SeveritySel::Medium => Severity::Medium,
            SeveritySel::High => Severity::High,
            SeveritySel::Critical => Severity::Critical,
        },
        redact: args.redact,
    }
}

pub fn run(args: ReportArgs) -> anyhow::Result<()> {
    let body = std::fs::read(&args.input)
        .with_context(|| format!("reading JSON report {}", args.input.display()))?;
    let report = SessionReport::from_json(&body)
        .with_context(|| format!("parsing JSON report {}", args.input.display()))?;
    let rendered = report.render(render_options(&args))?;

    match args.output {
        Some(path) => {
            write_file(&path, &rendered)?;
            // Informational: keep stdout clean for piping, so this goes to stderr.
            eprintln!("report written to {}", path.display());
            super::warn_if_raw(args.redact);
        }
        // Write straight to stdout so a closed downstream pipe (e.g. `| head`)
        // ends the program cleanly instead of panicking in `println!`.
        None => write_stdout(&rendered)?,
    }
    Ok(())
}

/// Write a report (raw by default: captured credentials inside) without
/// following a symlink at the destination and, on Unix, with `0600`
/// permissions regardless of umask or a pre-existing file's mode. A symlink
/// destination is refused outright: silently writing through it could
/// clobber an unrelated file the operator never named.
pub(super) fn write_file(path: &Path, body: &str) -> anyhow::Result<()> {
    use std::io::Write;
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        anyhow::ensure!(
            !metadata.file_type().is_symlink(),
            "refusing to write report through symlink {} (remove it or choose another --output)",
            path.display()
        );
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        // O_NOFOLLOW closes the check-then-open race on the final component.
        #[cfg(target_os = "linux")]
        options.custom_flags(0o400_000); // O_NOFOLLOW
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd"
        ))]
        options.custom_flags(0x0100); // O_NOFOLLOW
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("writing report {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // A pre-existing file keeps its old mode through open(); tighten it.
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("writing report {}", path.display()))?;
    }
    file.write_all(body.as_bytes())
        .with_context(|| format!("writing report {}", path.display()))
}

/// Ensure a final newline without a blank JSONL row; broken pipes exit cleanly.
pub(super) fn write_stdout(body: &str) -> anyhow::Result<()> {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    match out.write_all(body.as_bytes()).and_then(|()| {
        out.write_all(if body.is_empty() || body.ends_with('\n') {
            b""
        } else {
            b"\n"
        })
    }) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod write_file_tests {
    use super::*;

    #[test]
    fn writes_body_and_overwrites_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.json");
        write_file(&path, "one").unwrap();
        write_file(&path, "two").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "two");
    }

    #[cfg(unix)]
    #[test]
    fn report_file_is_owner_only_even_over_a_world_readable_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.json");
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_file(&path, "secret").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_destination_is_refused_and_target_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("victim.txt");
        std::fs::write(&target, "original").unwrap();
        let link = dir.path().join("report.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(write_file(&link, "clobber").is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "original");
    }
}
