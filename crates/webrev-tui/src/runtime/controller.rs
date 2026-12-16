//! Launch scans and export the live in-memory session.
use crate::app::{ExportOutcome, UiEvent};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use webrev_browser::{run_dynamic_with_report, BrowserPool, BrowserProfile};
use webrev_core::{redact_url, Endpoint, Finding, FindingKind, Method, Mission, OpsecConfig};
use webrev_extract::ExtractorRegistry;
use webrev_pipeline::{PipelineEvent, StageContext};
use webrev_report::{RenderOptions, SessionReport};
use webrev_storage::Storage;

/// Status line for a seed skipped because it is out of scope. Mirrors
/// `webrev dynamic`'s `eprintln!("skip out-of-scope: {}", redact_url(seed))`:
/// the seed may carry userinfo or a query-string token, and the TUI status
/// bar is an on-screen display, not a report, so it gets the same treatment
/// as everything else that stays masked regardless of `--redact`.
fn skip_out_of_scope_message(seed: &str) -> String {
    format!("dynamic: skip out-of-scope {}", redact_url(seed))
}

/// Status line for a dynamic-capture error on `seed`. The seed is redacted
/// for the same reason as [`skip_out_of_scope_message`]; the error itself is
/// `webrev_core::Error`, whose `Display` already redacts embedded URLs at the
/// construction site.
fn dynamic_error_message(seed: &str, err: &webrev_core::WebrevError) -> String {
    format!("dynamic error on {}: {err}", redact_url(seed))
}

/// Shared handles used to launch scans and export reports.
#[derive(Clone)]
pub(super) struct Controller {
    pub(super) mission: Arc<Mission>,
    pub(super) opsec: Arc<OpsecConfig>,
    pub(super) registry: Arc<ExtractorRegistry>,
    pub(super) storage: Arc<dyn Storage>,
    pub(super) cancel: CancellationToken,
    pub(super) report_path: PathBuf,
    pub(super) redact_report: bool,
    pub(super) explore: bool,
    pub(super) dom_invader: Option<bool>,
    pub(super) duration_secs: u64,
}

impl Controller {
    /// Launch a static pipeline, forwarding its events into `ui_tx`.
    pub(super) fn start_static(&self, ui_tx: crate::events::UiSender) {
        let builder = webrev_pipeline::stages::static_pipeline();
        let mut events = builder.subscribe();
        let ctx = StageContext::new(
            Arc::clone(&self.mission),
            Arc::clone(&self.opsec),
            Arc::clone(&self.registry),
            Arc::clone(&self.storage),
            self.cancel.clone(),
        );

        let forward_tx = ui_tx.clone();
        let forwarding = tokio::spawn(async move {
            loop {
                match events.recv().await {
                    Ok(event) => {
                        if forward_tx
                            .send_async(UiEvent::Pipeline(event))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        if forward_tx.send_async(UiEvent::Lagged(n)).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });

        let this = self.clone();
        tokio::spawn(async move {
            let message = match builder.run(ctx, Vec::new()).await {
                Ok(summary) => format!(
                    "static scan done: {} findings, {} errors",
                    summary.findings_emitted, summary.errors
                ),
                Err(e) => format!("static scan error: {e}"),
            };
            let _ = forwarding.await;
            this.finish_scan(&ui_tx, message).await;
        });
    }

    /// Launch a dynamic scan of each in-scope seed, persisting and surfacing the
    /// findings as they complete.
    pub(super) fn start_dynamic(&self, ui_tx: crate::events::UiSender) {
        let this = self.clone();
        let mission = Arc::clone(&self.mission);
        let opsec = Arc::clone(&self.opsec);
        let storage = Arc::clone(&self.storage);
        let cancel = self.cancel.clone();
        let explore = self.explore;
        let dom_invader = self.dom_invader;
        let duration = Duration::from_secs(self.duration_secs);

        tokio::spawn(async move {
            let profile = match BrowserProfile::from_opsec(&opsec).map(|p| {
                let p = p.with_scope(mission.scope.clone());
                let p = if explore {
                    p.with_interaction_policy(webrev_browser::InteractionPolicy::Explore)
                } else {
                    p
                };
                match dom_invader {
                    Some(enabled) => p.with_dom_invader(enabled),
                    None => p,
                }
            }) {
                Ok(profile) => profile,
                Err(e) => {
                    this.finish_scan(&ui_tx, format!("dynamic: profile error: {e}"))
                        .await;
                    return;
                }
            };

            let pool = BrowserPool::new(1);
            let mut total = 0usize;
            for seed in &mission.seeds {
                if !mission.scope.allows(seed) {
                    let _ = ui_tx
                        .send_async(UiEvent::Status(skip_out_of_scope_message(seed)))
                        .await;
                    continue;
                }
                match run_dynamic_with_report(
                    &pool,
                    &profile,
                    seed,
                    duration,
                    mission.id,
                    cancel.clone(),
                )
                .await
                {
                    Ok(report) => {
                        // Keep the coverage finding (refusals,
                        // truncation, DOM Invader coverage) exactly as
                        // the CLI dynamic pass stores it; dropping it
                        // made a TUI report look cleaner than it was.
                        let coverage =
                            report.coverage_finding(mission.id, seed, profile.interaction_policy);
                        let mut findings = report.findings;
                        findings.push(coverage);
                        total += findings.len();
                        for finding in findings {
                            let event = finding.clone();
                            let _ = record_dynamic_finding(storage.as_ref(), &mission, finding);
                            let _ = ui_tx
                                .send_async(UiEvent::Pipeline(PipelineEvent::Finding(Box::new(
                                    event,
                                ))))
                                .await;
                        }
                    }
                    Err(e) => {
                        let _ = ui_tx
                            .send_async(UiEvent::Status(dynamic_error_message(seed, &e)))
                            .await;
                    }
                }
            }
            // Close Chromium over CDP and reap it before the task ends, so the
            // pool drop does not kill it abruptly (warning + CDP ConnectionReset).
            pool.shutdown().await;
            this.finish_scan(&ui_tx, format!("dynamic scan done: {total} findings"))
                .await;
        });
    }

    /// Publish the bounded graph from stored evidence before releasing the UI
    /// to start another scan.
    pub(super) async fn finish_scan(&self, ui_tx: &crate::events::UiSender, message: String) {
        let result = async {
            let report = self.session_report()?;
            let graph = tokio::task::spawn_blocking(move || {
                report.relation_graph(RenderOptions {
                    redact: true,
                    ..RenderOptions::default()
                })
            })
            .await?;
            Ok::<_, anyhow::Error>(graph)
        }
        .await;

        let message = match result {
            Ok(graph) => {
                let _ = ui_tx.send_async(UiEvent::GraphUpdated(graph)).await;
                message
            }
            Err(_) => format!("{message}; could not refresh graph"),
        };
        let _ = ui_tx.send_async(UiEvent::ScanFinished(message)).await;
    }

    /// Export the report on a background task and report back with
    /// [`UiEvent::Exported`]. An existing file is only replaced when `overwrite`.
    pub(super) fn spawn_export(&self, overwrite: bool, ui_tx: crate::events::UiSender) {
        let this = self.clone();
        tokio::spawn(async move {
            let outcome = this
                .export_report(overwrite)
                .await
                .unwrap_or_else(|e| ExportOutcome::Failed(e.to_string()));
            let _ = ui_tx.send_async(UiEvent::Exported(outcome)).await;
        });
    }

    fn session_report(&self) -> anyhow::Result<SessionReport> {
        let findings = self.storage.findings_by_session(self.mission.id)?;
        let endpoints = self.storage.endpoints_by_session(self.mission.id)?;
        Ok(SessionReport::build(
            (*self.mission).clone(),
            findings,
            endpoints,
        ))
    }

    /// Build the JSON report for the current session and write it without
    /// blocking the event loop.
    pub(super) async fn export_report(&self, overwrite: bool) -> anyhow::Result<ExportOutcome> {
        let report = self.session_report()?;
        let json = report.export_json(self.redact_report)?;
        let path = self.report_path.clone();
        let written = {
            let path = path.clone();
            tokio::task::spawn_blocking(move || write_report(&path, json.as_bytes(), overwrite))
                .await??
        };
        Ok(if written {
            if self.redact_report {
                ExportOutcome::Written(format!(
                    "report written to {} (credentials masked)",
                    path.display()
                ))
            } else {
                ExportOutcome::Written(format!(
                    "report written to {}: raw, holds captured credentials (--redact to mask)",
                    path.display()
                ))
            }
        } else {
            ExportOutcome::Exists(path.display().to_string())
        })
    }
}

fn record_dynamic_finding(
    storage: &dyn Storage,
    mission: &Mission,
    finding: Finding,
) -> webrev_core::Result<()> {
    if finding.kind == FindingKind::Endpoint {
        if let Some(url) = finding.url.as_deref() {
            let method = finding
                .value
                .split_whitespace()
                .next()
                .map_or(Method::Unknown, Method::parse);
            let endpoint = Endpoint::new(url, method, finding.provenance.source)
                .with_scope(mission.scope.classify(url));
            storage.insert_endpoint(mission.id, endpoint)?;
        }
    }
    storage.insert_finding(finding)
}

/// Write `bytes` to `path` (raw reports hold captured credentials).
/// Without `overwrite` the file is created exclusively (`Ok(false)` if it
/// exists, no race, symlink not followed); with it the data goes to an
/// unpredictable sibling temp file created exclusively with owner-only
/// permissions and renamed over the target, so a failure never truncates an
/// existing report and a planted symlink (at the target or the temp name)
/// is never written through. On Unix the result is `0600`.
fn write_report(path: &Path, bytes: &[u8], overwrite: bool) -> std::io::Result<bool> {
    use std::io::Write;
    fn create_owner_only(path: &Path) -> std::io::Result<std::fs::File> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(path)
    }
    if overwrite {
        let tmp = path.with_extension(format!(
            "tmp-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let mut file = create_owner_only(&tmp)?;
        if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        drop(file);
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        return Ok(true);
    }
    match create_owner_only(path) {
        Ok(mut file) => {
            file.write_all(bytes)?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod redaction_tests {
    use super::*;
    use webrev_core::{Confidence, EndpointConfidence, Scope, Source, WebrevError};
    use webrev_storage::InMemoryStorage;

    #[tokio::test]
    async fn graph_recognizes_stored_browser_endpoints_and_masks_urls() {
        let mission = Mission::new("graph", Scope::new(vec!["app.test".into()], vec![]), vec![]);
        let storage = Arc::new(InMemoryStorage::new());
        storage.create_session(&mission).unwrap();
        let page = "https://app.test/dashboard";
        for token in ["dummy-credential-a", "dummy-credential-b"] {
            let endpoint = Endpoint::new(
                format!("https://app.test/api/users/42?token={token}"),
                Method::Get,
                Source::Browser,
            );
            let mut finding = Finding::from_endpoint(mission.id, &endpoint, Confidence::High);
            finding.add_provenance(webrev_core::Provenance::new(
                Source::Browser,
                Some(page.into()),
            ));
            record_dynamic_finding(storage.as_ref(), &mission, finding).unwrap();
        }
        let controller = Controller {
            mission: Arc::new(mission),
            opsec: Arc::new(OpsecConfig::default()),
            registry: Arc::new(ExtractorRegistry::with_defaults()),
            storage,
            cancel: CancellationToken::new(),
            report_path: PathBuf::new(),
            redact_report: false,
            explore: false,
            dom_invader: None,
            duration_secs: 8,
        };
        let (tx, mut rx) = crate::events::ui_channel();
        controller.finish_scan(&tx, "done".to_owned()).await;
        let UiEvent::GraphUpdated(graph) = rx.try_recv().unwrap() else {
            panic!("expected graph before scan completion");
        };
        let targets: Vec<_> = graph
            .edges()
            .iter()
            .filter(|(_, _, relation)| *relation == "requests")
            .map(|(from, to, _)| {
                assert_eq!(graph.nodes()[from].label, page);
                &graph.nodes()[to]
            })
            .collect();
        assert_eq!(targets.len(), 2);
        for node in targets {
            assert_eq!(node.confidence, Some(EndpointConfidence::Observed));
            assert!(node.label.starts_with("GET https://app.test/api/users/42"));
            assert!(!node.label.contains("dummy-credential"));
        }
        assert!(matches!(rx.try_recv().unwrap(), UiEvent::ScanFinished(_)));
    }

    // The TUI status bar is an on-screen display, not an exported report:
    // per docs/security.md, seeds and tokens here stay masked regardless of
    // `--redact`, the same as the CLI's `eprintln!("skip out-of-scope: {}",
    // redact_url(seed))` / `eprintln!("dynamic: {}", redact_url(seed))`.

    #[test]
    fn skip_message_redacts_userinfo_and_token() {
        let seed = "https://user:hunter2@app.example.com/start?token=abcdEFGH12345678";
        let message = skip_out_of_scope_message(seed);
        assert!(!message.contains("hunter2"), "got: {message}");
        assert!(!message.contains("abcdEFGH12345678"), "got: {message}");
        assert!(message.contains("[REDACTED]"), "got: {message}");
    }

    #[test]
    fn dynamic_error_message_redacts_the_seed() {
        let seed = "https://admin:s3cr3t-pass@app.example.com/";
        let err = WebrevError::Browser("navigation timed out".into());
        let message = dynamic_error_message(seed, &err);
        assert!(!message.contains("s3cr3t-pass"), "got: {message}");
        assert!(message.contains("navigation timed out"), "got: {message}");
    }
}

#[cfg(test)]
mod export_tests {
    use super::write_report;

    #[test]
    fn existing_report_is_kept_until_overwrite_is_confirmed() {
        let dir = std::env::temp_dir().join(format!("webrev-tui-export-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("report.json");
        let _ = std::fs::remove_file(&path);

        assert!(write_report(&path, b"first", false).unwrap());
        assert!(!write_report(&path, b"second", false).unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        assert!(write_report(&path, b"second", true).unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        assert!(!dir.join("report.json.tmp").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
