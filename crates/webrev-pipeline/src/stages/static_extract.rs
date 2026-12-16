// crates/webrev-pipeline/src/stages/static_extract.rs
//! Turns fetched `Content` into findings via `webrev-extract`. Performs **no**
//! network or filesystem I/O — all extraction is in-memory.
//!
//! Extraction is CPU-bound synchronous work (PERF-1): it runs on
//! `spawn_blocking` threads with a bounded degree of parallelism, never on
//! a tokio worker. Findings are emitted in input order regardless of
//! completion order, so reports stay deterministic. Cancellation is
//! honoured between resources; a single huge parse already running on a
//! blocking thread cannot be interrupted and its result is discarded.

use crate::events::PipelineEvent;
use crate::stage::{ItemReceiver, ItemSender, PipelineItem, Stage, StageContext};
use async_trait::async_trait;
use futures::stream::{FuturesUnordered, StreamExt};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::broadcast;
use webrev_core::{Confidence, Finding, FindingKind, Provenance, Result, Source, WebrevError};
use webrev_extract::{ExtractInput, ExtractionOutcome};

/// Upper bound on parallel extraction threads, whatever the machine.
const MAX_DEGREE: usize = 8;

/// The static analysis stage.
pub struct StaticExtractStage {
    degree: usize,
    in_flight: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
}

impl StaticExtractStage {
    #[must_use]
    pub fn new() -> Self {
        let degree = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .clamp(1, MAX_DEGREE);
        Self::with_degree(degree)
    }

    /// Explicit parallelism bound (tests, constrained hosts). Clamped to
    /// `1..=MAX_DEGREE`.
    #[must_use]
    pub fn with_degree(degree: usize) -> Self {
        Self {
            degree: degree.clamp(1, MAX_DEGREE),
            in_flight: Arc::new(AtomicUsize::new(0)),
            peak: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Highest number of resources extracted concurrently so far.
    #[must_use]
    pub fn peak_concurrency(&self) -> usize {
        self.peak.load(Ordering::Relaxed)
    }
}

impl Default for StaticExtractStage {
    fn default() -> Self {
        Self::new()
    }
}

/// One finished unit of work, ready to emit in sequence order.
struct Done {
    outcome: ExtractionOutcome,
    /// The extracted input, retained for module linking when eligible.
    input: Option<ExtractInput>,
}

#[async_trait]
impl Stage for StaticExtractStage {
    fn name(&self) -> &'static str {
        "static-extract"
    }

    #[allow(clippy::too_many_lines)] // one ordered parallel driver loop
    async fn run(
        &self,
        ctx: StageContext,
        mut input: ItemReceiver,
        out: ItemSender,
        events: broadcast::Sender<PipelineEvent>,
    ) -> Result<()> {
        let _ = events.send(PipelineEvent::StageStarted {
            stage: self.name().to_owned(),
        });
        // Cross-input batch pass (ARCH-7): the registry decides which
        // extractors link across inputs and what they retain; this
        // stage only offers each extracted input, in emission order.
        let mut batch = ctx.registry.batch_collector();
        let mut emitted = 0usize;
        let mut panicked: Vec<&'static str> = Vec::new();
        let mut truncated = 0usize;

        let mut tasks = FuturesUnordered::new();
        let mut ready: BTreeMap<u64, Done> = BTreeMap::new();
        let mut next_seq = 0u64;
        let mut emit_seq = 0u64;
        let mut input_open = true;

        // Emit every contiguous ready result. Returns false when the
        // downstream channel closed.
        macro_rules! drain_ready {
            () => {{
                let mut downstream_open = true;
                while let Some(done) = ready.remove(&emit_seq) {
                    emit_seq += 1;
                    panicked.extend(done.outcome.panicked_extractors.iter().copied());
                    truncated += done.outcome.truncated_findings;
                    for finding in done.outcome.findings {
                        if out.send(PipelineItem::Finding(finding)).await.is_err() {
                            downstream_open = false;
                            break;
                        }
                        emitted += 1;
                    }
                    if !downstream_open {
                        break;
                    }
                    if let Some(extract_input) = done.input {
                        ctx.registry.retain_for_batch(&mut batch, extract_input);
                    }
                    let _ = events.send(PipelineEvent::Progress {
                        stage: self.name().to_owned(),
                        processed: emitted,
                    });
                }
                downstream_open
            }};
        }

        loop {
            // Cancellation stops pulling new input; in-flight blocking
            // extractions drain and emit in order (a single huge parse
            // bounds the cancellation latency — it cannot be aborted).
            if ctx.cancel.is_cancelled() {
                input_open = false;
            }
            if !input_open && tasks.is_empty() {
                break;
            }
            // Only pull more input while a parallelism slot is free, so
            // queued bodies stay in the byte-bounded channel instead of
            // piling up in this stage.
            let want_input = input_open && tasks.len() < self.degree;
            tokio::select! {
                maybe = input.recv(), if want_input => {
                    match maybe {
                        None => input_open = false,
                        Some(PipelineItem::Content { url, kind, body, headers, bytes }) => {
                            let mut extract_input = ExtractInput::new(ctx.session_id, url, kind, body)
                                .with_headers(headers);
                            if let Some(bytes) = bytes {
                                extract_input = extract_input.with_bytes(bytes);
                            }
                            let seq = next_seq;
                            next_seq += 1;
                            let registry = Arc::clone(&ctx.registry);
                            let in_flight = Arc::clone(&self.in_flight);
                            let peak = Arc::clone(&self.peak);
                            // Wrap so a join error still carries its
                            // sequence number for ordered emission.
                            tasks.push(async move {
                                let joined = tokio::task::spawn_blocking(move || {
                                    let now = in_flight.fetch_add(1, Ordering::Relaxed) + 1;
                                    peak.fetch_max(now, Ordering::Relaxed);
                                    let outcome = registry.run_outcome(&extract_input);
                                    in_flight.fetch_sub(1, Ordering::Relaxed);
                                    Done {
                                        outcome,
                                        input: Some(extract_input),
                                    }
                                })
                                .await;
                                (seq, joined)
                            });
                        }
                        Some(PipelineItem::Finding(finding)) => {
                            // Findings produced upstream pass straight
                            // through, in sequence.
                            let seq = next_seq;
                            next_seq += 1;
                            ready.insert(seq, Done {
                                outcome: ExtractionOutcome::from_findings(vec![finding]),
                                input: None,
                            });
                        }
                    }
                }
                Some((seq, joined)) = tasks.next(), if !tasks.is_empty() => {
                    match joined {
                        Ok(done) => {
                            ready.insert(seq, done);
                        }
                        Err(join_err) => {
                            // Registry contains extractor panics per
                            // resource; a join error here is a stage bug.
                            // Record it as coverage loss and synthesise
                            // an empty result for that sequence so
                            // ordered emission cannot stall.
                            tracing::error!(error = %join_err, "extraction task failed");
                            panicked.push("extraction-task");
                            ready.insert(seq, Done {
                                outcome: ExtractionOutcome::default(),
                                input: None,
                            });
                        }
                    }
                }
            }
            if !drain_ready!() {
                return Ok(());
            }
        }

        if !ctx.cancel.is_cancelled() && !batch.is_empty() {
            // Cross-input linking is CPU work too; keep it off the
            // async worker. Panics are contained per extractor inside
            // `run_batch` and reported as coverage loss below.
            let registry = Arc::clone(&ctx.registry);
            let linked = tokio::task::spawn_blocking(move || registry.run_batch(&batch));
            match tokio::select! {
                () = ctx.cancel.cancelled() => None,
                joined = linked => Some(joined),
            } {
                Some(Ok(batch_outcome)) => {
                    panicked.extend(batch_outcome.panicked_extractors);
                    for finding in batch_outcome.findings {
                        if out.send(PipelineItem::Finding(finding)).await.is_err() {
                            return Ok(());
                        }
                        emitted += 1;
                    }
                }
                Some(Err(join_err)) => {
                    tracing::error!(error = %join_err, "batch extraction task failed");
                    panicked.push("batch-extraction");
                }
                None => {}
            }
        }

        let _ = events.send(PipelineEvent::StageCompleted {
            stage: self.name().to_owned(),
            emitted,
        });

        // Coverage honesty (BUG-3): contained panics or cap truncation
        // mean this stage did not see everything. Emit a coverage record
        // into the report and fail the stage so the CLI exits 4
        // (incomplete) instead of presenting a partial scan as clean.
        if !ctx.cancel.is_cancelled() && (!panicked.is_empty() || truncated > 0) {
            panicked.sort_unstable();
            panicked.dedup();
            let message = format!(
                "static extraction incomplete: {} extractor panic(s) contained ({}), \
                 {truncated} finding(s) truncated by the per-input cap",
                panicked.len(),
                panicked.join(", ")
            );
            let mut coverage = Finding::new(
                ctx.session_id,
                FindingKind::ScanCoverage,
                None,
                message.clone(),
                Confidence::High,
                Provenance::new(Source::JsAst, None),
            );
            coverage.detectors.push("static-extract".into());
            let _ = out.send(PipelineItem::Finding(coverage)).await;
            return Err(WebrevError::Pipeline(message));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio_util::sync::CancellationToken;
    use webrev_core::{Mission, OpsecConfig, Scope};
    use webrev_extract::{ContentKind, Extractor, ExtractorRegistry};
    use webrev_storage::InMemoryStorage;

    fn ctx(registry: ExtractorRegistry) -> StageContext {
        StageContext::new(
            Arc::new(Mission::new(
                "extract-test",
                Scope::new(vec!["example.test".into()], vec![]),
                vec![],
            )),
            Arc::new(OpsecConfig::default()),
            Arc::new(registry),
            Arc::new(InMemoryStorage::new()),
            CancellationToken::new(),
        )
    }

    fn content(n: usize) -> PipelineItem {
        PipelineItem::Content {
            url: Some(format!("https://example.test/{n}.js")),
            kind: ContentKind::JavaScript,
            body: format!("fetch('/api/{n}');"),
            headers: Vec::new(),
            bytes: None,
        }
    }

    async fn run_stage(
        stage: &StaticExtractStage,
        registry: ExtractorRegistry,
        items: Vec<PipelineItem>,
    ) -> (Result<()>, Vec<Finding>) {
        let (in_tx, in_rx) = crate::stage::item_channel();
        let (out_tx, mut out_rx) = crate::stage::item_channel();
        let (events, _rx) = broadcast::channel(64);
        let feeder = tokio::spawn(async move {
            for item in items {
                if in_tx.send(item).await.is_err() {
                    break;
                }
            }
        });
        let collector = tokio::spawn(async move {
            let mut findings = Vec::new();
            while let Some(item) = out_rx.recv().await {
                if let PipelineItem::Finding(f) = item {
                    findings.push(f);
                }
            }
            findings
        });
        let result = stage.run(ctx(registry), in_rx, out_tx, events).await;
        let _ = feeder.await;
        let findings = collector.await.expect("collector");
        (result, findings)
    }

    /// Findings come out in input order even though extraction is
    /// parallel, and the observed concurrency never exceeds the degree.
    #[tokio::test]
    async fn parallel_extraction_is_bounded_and_ordered() {
        // Slow extractor: forces overlap and out-of-order completion.
        struct Slow;
        impl Extractor for Slow {
            fn name(&self) -> &'static str {
                "slow"
            }
            fn priority(&self) -> u8 {
                50
            }
            fn applies_to(&self, _input: &ExtractInput) -> bool {
                true
            }
            fn extract(&self, input: &ExtractInput) -> Vec<Finding> {
                std::thread::sleep(std::time::Duration::from_millis(30));
                vec![Finding::new(
                    input.session_id,
                    FindingKind::Config,
                    input.url.clone(),
                    input.url.clone().unwrap_or_default(),
                    Confidence::Low,
                    Provenance::new(Source::JsAst, None),
                )]
            }
        }
        let mut registry = ExtractorRegistry::new();
        registry.register(Box::new(Slow));
        let stage = StaticExtractStage::with_degree(3);
        let items: Vec<_> = (0..12).map(content).collect();
        let (result, findings) = run_stage(&stage, registry, items).await;
        result.expect("stage ok");
        let values: Vec<&str> = findings.iter().map(|f| f.value.as_str()).collect();
        let expected: Vec<String> = (0..12)
            .map(|n| format!("https://example.test/{n}.js"))
            .collect();
        assert_eq!(values, expected);
        assert!(
            stage.peak_concurrency() <= 3,
            "peak {} exceeded degree",
            stage.peak_concurrency()
        );
        assert!(
            stage.peak_concurrency() >= 2,
            "extraction never actually overlapped (peak {})",
            stage.peak_concurrency()
        );
    }

    /// ARCH-7: a batch extractor's hook is called generically by the
    /// stage — retained inputs arrive in emission order and batch
    /// findings are emitted after the per-input ones, with no
    /// extractor name or concrete type known to the pipeline.
    #[tokio::test]
    async fn batch_hook_is_called_generically_after_per_input_findings() {
        struct Batchy {
            retained_urls: Arc<Mutex<Vec<String>>>,
        }
        impl Extractor for Batchy {
            fn name(&self) -> &'static str {
                "batchy"
            }
            fn priority(&self) -> u8 {
                50
            }
            fn applies_to(&self, _input: &ExtractInput) -> bool {
                true
            }
            fn extract(&self, input: &ExtractInput) -> Vec<Finding> {
                vec![Finding::new(
                    input.session_id,
                    FindingKind::Config,
                    input.url.clone(),
                    format!("single:{}", input.url.clone().unwrap_or_default()),
                    Confidence::Low,
                    Provenance::new(Source::JsAst, None),
                )]
            }
            fn wants_batch(&self) -> bool {
                true
            }
            fn retain_batch_input(&self, retained: &mut Vec<ExtractInput>, input: ExtractInput) {
                // Retention policy is the extractor's: keep only .js.
                if input.url.as_deref().is_some_and(|u| {
                    u.rsplit('.')
                        .next()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("js"))
                }) {
                    retained.push(input);
                }
            }
            fn extract_batch(&self, inputs: &[ExtractInput]) -> Vec<Finding> {
                let urls: Vec<String> = inputs.iter().filter_map(|i| i.url.clone()).collect();
                *self.retained_urls.lock().unwrap() = urls.clone();
                vec![Finding::new(
                    inputs[0].session_id,
                    FindingKind::Config,
                    None,
                    format!("batch:{}", urls.join(",")),
                    Confidence::Medium,
                    Provenance::new(Source::JsAst, None),
                )]
            }
        }
        let retained_urls = Arc::new(Mutex::new(Vec::new()));
        let mut registry = ExtractorRegistry::new();
        registry.register(Box::new(Batchy {
            retained_urls: Arc::clone(&retained_urls),
        }));
        let stage = StaticExtractStage::with_degree(2);
        let (result, findings) = run_stage(&stage, registry, vec![content(0), content(1)]).await;
        result.expect("stage ok");
        let values: Vec<&str> = findings.iter().map(|f| f.value.as_str()).collect();
        assert_eq!(
            values,
            vec![
                "single:https://example.test/0.js",
                "single:https://example.test/1.js",
                "batch:https://example.test/0.js,https://example.test/1.js",
            ]
        );
        assert_eq!(retained_urls.lock().unwrap().len(), 2);
    }

    /// ARCH-7 negative: without any batch extractor nothing is
    /// retained and no batch findings appear (the default hook).
    #[tokio::test]
    async fn no_batch_extractor_means_no_batch_findings() {
        struct Slowless;
        impl Extractor for Slowless {
            fn name(&self) -> &'static str {
                "slowless"
            }
            fn priority(&self) -> u8 {
                50
            }
            fn applies_to(&self, _input: &ExtractInput) -> bool {
                true
            }
            fn extract(&self, _input: &ExtractInput) -> Vec<Finding> {
                Vec::new()
            }
        }
        let mut registry = ExtractorRegistry::new();
        registry.register(Box::new(Slowless));
        assert!(!registry.has_batch_extractors());
        let stage = StaticExtractStage::with_degree(1);
        let (result, findings) = run_stage(&stage, registry, vec![content(0)]).await;
        result.expect("stage ok");
        assert_eq!(findings, [] as [webrev_core::Finding; 0]);
    }

    /// ARCH-13: a panicking batch pass is contained, named in the
    /// coverage record, and fails the stage (never silently clean).
    #[tokio::test]
    async fn panicking_batch_pass_is_contained_and_reported() {
        struct BatchBoom;
        impl Extractor for BatchBoom {
            fn name(&self) -> &'static str {
                "batch-boom"
            }
            fn priority(&self) -> u8 {
                50
            }
            fn applies_to(&self, _input: &ExtractInput) -> bool {
                true
            }
            fn extract(&self, _input: &ExtractInput) -> Vec<Finding> {
                Vec::new()
            }
            fn wants_batch(&self) -> bool {
                true
            }
            fn retain_batch_input(&self, retained: &mut Vec<ExtractInput>, input: ExtractInput) {
                retained.push(input);
            }
            fn extract_batch(&self, _inputs: &[ExtractInput]) -> Vec<Finding> {
                panic!("batch exploded");
            }
        }
        let mut registry = ExtractorRegistry::new();
        registry.register(Box::new(BatchBoom));
        let stage = StaticExtractStage::with_degree(1);
        let (result, findings) = run_stage(&stage, registry, vec![content(0)]).await;
        assert!(result.is_err(), "batch panic must fail the stage");
        assert!(
            findings
                .iter()
                .any(|f| f.kind == FindingKind::ScanCoverage && f.value.contains("batch-boom")),
            "coverage names the extractor: {findings:?}"
        );
    }

    /// A panicking extractor is contained per resource, other findings
    /// still flow, and the stage reports incomplete coverage.
    #[tokio::test]
    async fn panicking_extractor_is_contained_and_stage_reports_incomplete() {
        struct Boom;
        impl Extractor for Boom {
            fn name(&self) -> &'static str {
                "boom"
            }
            fn priority(&self) -> u8 {
                60
            }
            fn applies_to(&self, _input: &ExtractInput) -> bool {
                true
            }
            fn extract(&self, _input: &ExtractInput) -> Vec<Finding> {
                panic!("boom");
            }
        }
        let seen = Arc::new(Mutex::new(0usize));
        let mut registry = ExtractorRegistry::new();
        registry.register(Box::new(Boom));
        let stage = StaticExtractStage::with_degree(2);
        let (result, findings) = run_stage(&stage, registry, vec![content(0), content(1)]).await;
        assert!(result.is_err(), "incomplete coverage must fail the stage");
        assert!(
            findings.iter().any(|f| f.kind == FindingKind::ScanCoverage),
            "coverage finding emitted: {findings:?}"
        );
        drop(seen);
    }
}
