// crates/webrev-cli/src/commands/active_scan.rs
//! `webrev active`: lightweight, opt-in vulnerability probing against the
//! mission seeds (a standalone run has no prior recon to draw endpoints
//! from — pair this with `webrev scan --active` to probe everything a
//! static/dynamic pass already discovered).

use super::{
    build_mission, cancel_on_ctrl_c, no_requests_reason, scan_outcome, write_session_report,
};
use crate::cli::ScanArgs;
use crate::progress::{note, Progress};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use webrev_core::{Endpoint, Finding, FindingKind, Method, Mission, OpsecConfig, Source};
use webrev_pipeline::{run_active_scan_mining, HeaderMiningInput};
use webrev_storage::{InMemoryStorage, Storage};

pub async fn run(args: ScanArgs) -> anyhow::Result<()> {
    let (mission, opsec) = build_mission(&args)?;
    let storage: Arc<dyn Storage> = Arc::new(InMemoryStorage::new());
    storage.create_session(&mission)?;
    note!("mission '{}' — active scan", mission.name);
    note!("active scanning sends abnormal traffic: authorized targets only.");

    let endpoints: Vec<Endpoint> = mission
        .seeds
        .iter()
        .filter(|s| mission.scope.allows(s))
        .map(|s| Endpoint::new(s.clone(), Method::Get, Source::Html))
        .collect();

    let cancel = CancellationToken::new();
    cancel_on_ctrl_c(&cancel);
    let mining = mining_input(&args, &[])?;
    let findings = run_pass(&opsec, &mission, &endpoints, &mining, cancel.clone()).await?;
    let incomplete = no_requests_reason(&findings, "active");

    let stored = findings.len();
    for finding in findings {
        storage.insert_finding(finding)?;
    }

    note!("active findings stored: {}", stored);
    let interrupted = cancel.is_cancelled();
    let report = write_session_report(&mission, storage.as_ref(), &args, interrupted)?;
    scan_outcome(&report, args.fail_on, incomplete, interrupted)
}

/// Header-mining candidates: names extracted statically from the
/// target (`HeaderName` findings) first, then the operator's local
/// wordlist file when given. A missing/unreadable file is a hard
/// error before any probe is sent.
pub(super) fn mining_input(
    args: &ScanArgs,
    captured: &[Finding],
) -> anyhow::Result<HeaderMiningInput> {
    let mut static_names: Vec<(Option<String>, String)> = captured
        .iter()
        .filter(|f| f.kind == FindingKind::HeaderName)
        .map(|f| {
            let origin = f
                .provenance
                .location
                .as_deref()
                .and_then(|loc| reqwest::Url::parse(loc).ok())
                .map(|url| url.origin().ascii_serialization());
            (origin, f.value.clone())
        })
        .collect();
    // Impact families first so response-header noise extracted from
    // bundles cannot fill the candidate cap before identity names.
    let rank = |name: &str| {
        webrev_pipeline::wordlists::headers()
            .iter()
            .find(|e| e.name.eq_ignore_ascii_case(name))
            .map_or(4, |e| match e.family {
                "identity" => 0,
                "debug" => 1,
                "override" => 2,
                "cache" => 3,
                _ => 4,
            })
    };
    static_names.sort_by_key(|(_, name)| rank(name));
    let user_names = match &args.wordlist_headers_file {
        Some(path) => {
            let meta = std::fs::metadata(path).map_err(|e| {
                anyhow::anyhow!("reading wordlist headers file {}: {e}", path.display())
            })?;
            anyhow::ensure!(
                meta.len() <= 4 * 1024 * 1024,
                "wordlist headers file {} is over 4 MiB",
                path.display()
            );
            let text = std::fs::read_to_string(path).map_err(|e| {
                anyhow::anyhow!("reading wordlist headers file {}: {e}", path.display())
            })?;
            let names = webrev_pipeline::wordlists::parse_user_wordlist(&text, true);
            anyhow::ensure!(
                !names.is_empty(),
                "wordlist headers file {} contains no valid header names",
                path.display()
            );
            names
        }
        None => Vec::new(),
    };
    Ok(HeaderMiningInput {
        static_names,
        user_names,
    })
}

pub(super) async fn run_pass(
    opsec: &OpsecConfig,
    mission: &Mission,
    endpoints: &[Endpoint],
    mining: &HeaderMiningInput,
    cancel: CancellationToken,
) -> anyhow::Result<Vec<Finding>> {
    let progress = Progress::start("active");
    progress.stage(&format!("probing {} endpoints", endpoints.len()));
    // Ctrl-C is wired by the caller via `cancel_on_ctrl_c`; the scan
    // itself honours the token cooperatively.
    let result =
        run_active_scan_mining(opsec, &mission.scope, mission.id, endpoints, mining, cancel).await;
    progress.finish().await;
    Ok(result?)
}
