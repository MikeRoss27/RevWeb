// crates/webrev-pipeline/src/stages/store.rs
//! Deduplicates with `Finding::dedup_key` before recording in memory through
//! the [`Storage`](webrev_storage::Storage) port. Normalized endpoint exports
//! resolve relative references while finding evidence keeps its original URL.

use crate::events::PipelineEvent;
use crate::stage::{PipelineItem, Stage, StageContext};
use async_trait::async_trait;
use std::collections::BTreeSet;
use tokio::sync::broadcast;
use webrev_core::{
    normalize_url_with_pattern, Confidence, Endpoint, Finding, FindingKind, Method, Provenance,
    Result, Source, WebrevError,
};

/// Stored-findings bounds for one scan (BUG-3). Generous against real
/// crawls (default `max_pages` is 50); hitting them means the report is
/// truncated, which is recorded as a coverage finding and a stage error
/// (CLI exit 4), never silent loss.
pub const MAX_STORED_FINDINGS: usize = 200_000;
pub const MAX_STORED_FINDING_BYTES: usize = 256 * 1024 * 1024;

/// The persistence stage. Terminal in the standard pipeline; it forwards each
/// *stored* finding downstream so the engine can count unique results.
pub struct StoreStage {
    max_findings: usize,
    max_bytes: usize,
}

impl StoreStage {
    #[must_use]
    pub fn new() -> Self {
        Self::with_caps(MAX_STORED_FINDINGS, MAX_STORED_FINDING_BYTES)
    }

    /// Explicit caps (tests).
    #[must_use]
    pub fn with_caps(max_findings: usize, max_bytes: usize) -> Self {
        Self {
            max_findings,
            max_bytes,
        }
    }
}

impl Default for StoreStage {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
#[allow(clippy::too_many_lines)] // drain + caps + coverage emission
impl Stage for StoreStage {
    fn name(&self) -> &'static str {
        "store"
    }

    async fn run(
        &self,
        ctx: StageContext,
        mut input: crate::stage::ItemReceiver,
        out: crate::stage::ItemSender,
        events: broadcast::Sender<PipelineEvent>,
    ) -> Result<()> {
        let _ = events.send(PipelineEvent::StageStarted {
            stage: self.name().to_owned(),
        });
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut stored = 0usize;
        let mut stored_bytes = 0usize;
        let mut truncated = 0usize;
        let mut resolver = crate::targets::EndpointResolver::new(&ctx.mission);

        loop {
            let item = tokio::select! {
                () = ctx.cancel.cancelled() => break,
                maybe = input.recv() => match maybe {
                    Some(item) => item,
                    None => break,
                },
            };

            // The store stage only acts on findings; stray content is ignored.
            let PipelineItem::Finding(finding) = item else {
                continue;
            };

            // Bounds: a *new* finding beyond the cap is dropped and
            // counted; duplicates of stored findings still merge their
            // provenance (they add no new row). The dedup set itself is
            // bounded by the same cap.
            let key = finding.dedup_key();
            let is_new = !seen.contains(&key);
            let approx = crate::stage::finding_approx_bytes(&finding);
            if (is_new && stored >= self.max_findings)
                || stored_bytes.saturating_add(approx) > self.max_bytes
            {
                truncated += 1;
                continue;
            }
            // Merge repeated resources without dropping distinct facts on one URL.
            // RUST-7: a duplicate non-endpoint is consumed by the
            // merge with zero clones; a finding that still has work
            // here (first sighting: event + downstream; duplicate
            // endpoint: side-table merge) is cloned once for storage.
            // The dedup key computed above is handed over, not
            // recomputed inside storage.
            let mut finding = Some(finding);
            let to_store = if !is_new
                && finding
                    .as_ref()
                    .is_some_and(|f| f.kind != FindingKind::Endpoint)
            {
                finding.take().expect("finding present")
            } else {
                finding.as_ref().expect("finding present").clone()
            };
            if let Err(e) = ctx.storage.insert_finding_keyed(to_store, key.clone()) {
                let _ = events.send(PipelineEvent::Error {
                    stage: self.name().to_owned(),
                    message: format!("insert_finding: {e}"),
                });
                continue;
            }
            // Storage merges provenance and independent evidence even when
            // this stage suppresses duplicate events and endpoint rows.
            let first_seen = seen.insert(key);
            // Duplicates merge provenance/evidence into the stored
            // row, so they charge the byte bound too.
            stored_bytes = stored_bytes.saturating_add(approx);
            let Some(finding) = finding else {
                continue; // duplicate merged by value above
            };

            // Fan out to the typed side-tables and emit kind-specific
            // events. Every other kind — including unknown/future
            // ones (RUST-9) — is stored and forwarded with no
            // side-table.
            if finding.kind == FindingKind::Endpoint {
                let method = finding
                    .value
                    .split_whitespace()
                    .next()
                    .map_or(Method::Unknown, Method::parse);
                let raw = resolver.resolve(&finding).map_or_else(
                    || finding.url.clone().unwrap_or_else(|| finding.value.clone()),
                    |url| url.to_string(),
                );
                let (normalized, inferred_pattern) = normalize_url_with_pattern(&raw);
                // Classify against the mission scope on the raw (host-bearing)
                // URL before normalization strips nothing host-relevant.
                let endpoint_scope = ctx.mission.scope.classify(&raw);
                let mut endpoint = Endpoint::new(normalized, method, finding.provenance.source)
                    .with_scope(endpoint_scope);
                if inferred_pattern {
                    endpoint = endpoint.with_inferred_pattern();
                }
                if let Err(e) = ctx.storage.insert_endpoint(ctx.session_id, endpoint) {
                    let _ = events.send(PipelineEvent::Error {
                        stage: self.name().to_owned(),
                        message: format!("insert_endpoint: {e}"),
                    });
                }
            } else if finding.kind == FindingKind::Secret {
                // `value` is already a fingerprint (see core::sanitize).
                if let Err(e) = ctx.storage.insert_secret(ctx.session_id, &finding.value) {
                    let _ = events.send(PipelineEvent::Error {
                        stage: self.name().to_owned(),
                        message: format!("insert_secret: {e}"),
                    });
                }
                let _ = events.send(PipelineEvent::SecretDetected {
                    fingerprint: finding.value.clone(),
                    plaintext: finding.plaintext.clone(),
                });
            }

            if !first_seen {
                continue;
            }

            let _ = events.send(PipelineEvent::Finding(Box::new(finding.clone())));
            stored += 1;

            if out.send(PipelineItem::Finding(finding)).await.is_err() {
                // No tail drainer; that is fine for a terminal stage.
                break;
            }
        }

        let _ = events.send(PipelineEvent::StageCompleted {
            stage: self.name().to_owned(),
            emitted: stored,
        });
        if truncated > 0 && !ctx.cancel.is_cancelled() {
            let message = format!(
                "finding storage truncated: {truncated} finding(s) dropped at the                  {}/{} cap ({} findings, ~{} bytes stored)",
                self.max_findings, self.max_bytes, stored, stored_bytes
            );
            let mut coverage = Finding::new(
                ctx.session_id,
                FindingKind::ScanCoverage,
                None,
                message.clone(),
                Confidence::High,
                Provenance::new(Source::JsAst, None),
            );
            coverage.detectors.push("store".into());
            // Bypass the cap for the coverage record itself, and surface
            // it downstream too.
            let _ = ctx.storage.insert_finding(coverage.clone());
            let _ = out.send(PipelineItem::Finding(coverage)).await;
            return Err(WebrevError::Pipeline(message));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;
    use webrev_core::{Mission, OpsecConfig, Scope, SessionId};
    use webrev_extract::ExtractorRegistry;
    use webrev_storage::{InMemoryStorage, Storage};

    #[tokio::test]
    async fn cap_truncates_counts_and_reports() {
        let mission = Arc::new(Mission::new(
            "store-cap",
            Scope::new(vec!["example.test".into()], vec![]),
            vec![],
        ));
        let session = mission.id;
        let storage = Arc::new(InMemoryStorage::new());
        let ctx = StageContext::new(
            mission,
            Arc::new(OpsecConfig::default()),
            Arc::new(ExtractorRegistry::new()),
            storage.clone(),
            CancellationToken::new(),
        );
        let (in_tx, in_rx) = crate::stage::item_channel();
        let (out_tx, mut out_rx) = crate::stage::item_channel();
        let (events, _rx) = broadcast::channel(16);
        let feeder = tokio::spawn(async move {
            for n in 0..5 {
                let finding = Finding::new(
                    session,
                    FindingKind::Config,
                    None,
                    format!("finding-{n}"),
                    Confidence::Low,
                    Provenance::new(Source::JsAst, None),
                );
                if in_tx.send(PipelineItem::Finding(finding)).await.is_err() {
                    break;
                }
            }
        });
        let stage = StoreStage::with_caps(3, usize::MAX);
        let result = stage.run(ctx, in_rx, out_tx, events).await;
        let _ = feeder.await;
        assert!(result.is_err(), "truncation must fail the stage");
        let stored = storage.findings_by_session(session).unwrap();
        // 3 findings + the coverage record naming the truncation.
        assert_eq!(stored.len(), 4);
        assert!(stored
            .iter()
            .any(|f| f.kind == FindingKind::ScanCoverage && f.value.contains("2 finding(s)")));
        let mut downstream = 0;
        while out_rx.try_recv().is_ok() {
            downstream += 1;
        }
        assert_eq!(downstream, 4);
        let _ = SessionId::new();
    }

    /// ARCH-13/B1: at the cap, a duplicate of a stored finding still
    /// merges its provenance (no truncation, no error); only new
    /// findings beyond the cap are dropped.
    #[tokio::test]
    async fn duplicate_beyond_cap_still_merges() {
        let mission = Arc::new(Mission::new(
            "store-cap-dup",
            Scope::new(vec!["example.test".into()], vec![]),
            vec![],
        ));
        let session = mission.id;
        let storage = Arc::new(InMemoryStorage::new());
        let ctx = StageContext::new(
            mission,
            Arc::new(OpsecConfig::default()),
            Arc::new(ExtractorRegistry::new()),
            storage.clone(),
            CancellationToken::new(),
        );
        let (in_tx, in_rx) = crate::stage::item_channel();
        let (out_tx, mut out_rx) = crate::stage::item_channel();
        let (events, _rx) = broadcast::channel(16);
        let mk = move |location: &str| {
            Finding::new(
                session,
                FindingKind::Config,
                None,
                "same-finding",
                Confidence::Low,
                Provenance::new(Source::JsAst, Some(location.into())),
            )
        };
        let feeder = tokio::spawn(async move {
            for location in ["a.js", "b.js", "c.js"] {
                if in_tx
                    .send(PipelineItem::Finding(mk(location)))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        let stage = StoreStage::with_caps(1, usize::MAX);
        let result = stage.run(ctx, in_rx, out_tx, events).await;
        let _ = feeder.await;
        result.expect("duplicates at cap must not truncate");
        let stored = storage.findings_by_session(session).unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].provenances.len(), 3, "all provenances merged");
        let mut downstream = 0;
        while out_rx.try_recv().is_ok() {
            downstream += 1;
        }
        assert_eq!(downstream, 1, "only the first sighting is forwarded");
    }
}
