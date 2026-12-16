// crates/webrev-extract/src/registry.rs
//! The priority-ordered collection of extractors.

use crate::extractors::{
    inline_scripts, BucketExtractor, ConfigExtractor, CspExtractor, DomSinkExtractor,
    GhostEndpointExtractor, GraphQlExtractor, HtmlExtractor, JsAstExtractor, JsRegexExtractor,
    JwtExtractor, ManifestExtractor, NextJsExtractor, NuxtExtractor, ParamExtractor,
    SecretExtractor, SourceMapExtractor, SpaRouteExtractor, TechExtractor, WasmExtractor,
};
use crate::timing::ExtractorTimings;
use crate::traits::{ContentKind, ExtractInput, Extractor};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use webrev_core::Finding;

/// An ordered set of extractors. Construct with [`ExtractorRegistry::with_defaults`]
/// for the standard pipeline, or [`ExtractorRegistry::new`] + [`register`] to
/// build a custom set in tests.
///
/// [`register`]: ExtractorRegistry::register
#[derive(Default)]
pub struct ExtractorRegistry {
    extractors: Vec<Box<dyn Extractor>>,
    timing: Option<Mutex<ExtractorTimings>>,
}

impl ExtractorRegistry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The standard registry used by the pipeline: HTML + both JS strategies +
    /// source-map detection, ordered by priority. Detected secrets include plaintext.
    #[must_use]
    pub fn with_defaults() -> Self {
        let mut reg = Self::new();
        reg.register(Box::new(JsAstExtractor::new()));
        reg.register(Box::new(HtmlExtractor::new()));
        reg.register(Box::new(JsRegexExtractor::new()));
        reg.register(Box::new(SecretExtractor::with_random_key()));
        reg.register(Box::new(SourceMapExtractor::new()));
        reg.register(Box::new(TechExtractor::new()));
        reg.register(Box::new(GraphQlExtractor::new()));
        reg.register(Box::new(SpaRouteExtractor::new()));
        reg.register(Box::new(NextJsExtractor::new()));
        reg.register(Box::new(NuxtExtractor));
        reg.register(Box::new(ParamExtractor::new()));
        reg.register(Box::new(ConfigExtractor::new()));
        reg.register(Box::new(ManifestExtractor::new()));
        reg.register(Box::new(BucketExtractor::new()));
        reg.register(Box::new(JwtExtractor::new()));
        reg.register(Box::new(DomSinkExtractor::new()));
        reg.register(Box::new(CspExtractor::new()));
        reg.register(Box::new(GhostEndpointExtractor::new()));
        reg.register(Box::new(WasmExtractor::new()));
        reg
    }

    /// Insert an extractor, keeping the collection sorted by descending
    /// priority (stable, so equal priorities retain insertion order).
    pub fn register(&mut self, extractor: Box<dyn Extractor>) {
        self.extractors.push(extractor);
        self.extractors
            .sort_by_key(|e| std::cmp::Reverse(e.priority()));
    }

    /// Names of the registered extractors in priority order.
    #[must_use]
    pub fn names(&self) -> Vec<&'static str> {
        self.extractors.iter().map(|e| e.name()).collect()
    }

    /// Accumulate per-extractor wall time during [`run`](Self::run).
    ///
    /// Off by default: an un-timed registry performs no clock reads. Calling
    /// this twice is harmless.
    pub fn enable_timing(&mut self) {
        self.timing
            .get_or_insert_with(|| Mutex::new(ExtractorTimings::new()));
    }

    /// A snapshot of the accumulated timings, or `None` when timing is off.
    #[must_use]
    pub fn timings(&self) -> Option<ExtractorTimings> {
        self.timing.as_ref().map(|timing| {
            timing
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        })
    }

    /// Whether any registered extractor runs a cross-input batch pass
    /// (ARCH-7). Callers use this to decide whether retaining inputs is
    /// worth anything at all.
    #[must_use]
    pub fn has_batch_extractors(&self) -> bool {
        self.extractors.iter().any(|e| e.wants_batch())
    }

    /// Start collecting inputs for the batch pass. The collector keeps
    /// one retained-input vec per batch extractor (each applies its
    /// own retention bounds), so callers stay agnostic of which
    /// extractors link across inputs and how.
    #[must_use]
    pub fn batch_collector(&self) -> BatchCollector {
        BatchCollector {
            retained: self
                .extractors
                .iter()
                .map(|e| e.wants_batch().then(Vec::new))
                .collect(),
        }
    }

    /// Offer one extracted input to every batch extractor's retention
    /// policy, in registry order. The input is cloned only when more
    /// than one batch extractor exists; with the usual single batch
    /// extractor it is moved, exactly as the old hard-coded module
    /// linking retained it.
    pub fn retain_for_batch(&self, collector: &mut BatchCollector, input: ExtractInput) {
        let batch: Vec<usize> = self
            .extractors
            .iter()
            .enumerate()
            .filter(|(_, e)| e.wants_batch())
            .map(|(i, _)| i)
            .collect();
        let mut input = Some(input);
        for (pos, i) in batch.iter().enumerate() {
            let Some(slot) = collector.retained.get_mut(*i).and_then(Option::as_mut) else {
                continue;
            };
            let offered = if pos + 1 == batch.len() {
                input.take()
            } else {
                input.clone()
            };
            if let (Some(offered), Some(extractor)) = (offered, self.extractors.get(*i)) {
                extractor.retain_batch_input(slot, offered);
            }
        }
    }

    /// Run every batch extractor over its retained inputs, in registry
    /// order, containing panics per extractor (BUG-3 honesty: a
    /// panicked batch pass is reported, never silently clean).
    #[must_use]
    pub fn run_batch(&self, collector: &BatchCollector) -> BatchOutcome {
        let mut outcome = BatchOutcome::default();
        for (extractor, retained) in self.extractors.iter().zip(&collector.retained) {
            let Some(inputs) = retained else { continue };
            if inputs.is_empty() {
                continue;
            }
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                extractor.extract_batch(inputs)
            })) {
                Ok(findings) => outcome.findings.extend(findings),
                Err(_) => outcome.panicked_extractors.push(extractor.name()),
            }
        }
        outcome
    }

    /// Run every applicable extractor against `input` and concatenate their
    /// findings (deduplication is the pipeline's responsibility).
    ///
    /// For HTML inputs this also cascades into the inline `<script>` bodies,
    /// running the JavaScript extractors on each so endpoints and source-map
    /// comments embedded in the page are not missed.
    #[must_use]
    pub fn run(&self, input: &ExtractInput) -> Vec<Finding> {
        self.run_outcome(input).findings
    }

    /// [`run`](Self::run) with the coverage facts a caller needs to stay
    /// honest: which extractors panicked (contained per resource, BUG-3 /
    /// PERF-1) and whether the per-input findings cap truncated output.
    /// A non-empty `panicked_extractors` or a truncated outcome means
    /// coverage of this input is incomplete — never silently clean.
    #[must_use]
    pub fn run_outcome(&self, input: &ExtractInput) -> ExtractionOutcome {
        match &self.timing {
            Some(timing) => {
                // Collect locally, merge after: holding the shared lock
                // across the run would serialise parallel extraction.
                let mut local = ExtractorTimings::new();
                let outcome = self.run_with(input, &mut local);
                timing
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .merge(local);
                outcome
            }
            None => self.run_with(input, &mut NoTiming),
        }
    }

    /// Shared extraction loop. `sink` decides whether timings are recorded;
    /// with [`NoTiming`] the compiler folds the branch, clock read and call
    /// away entirely.
    fn run_with(&self, input: &ExtractInput, sink: &mut impl TimingSink) -> ExtractionOutcome {
        let mut outcome = ExtractionOutcome::default();
        self.run_one_input(input, sink, &mut outcome);

        if input.kind == ContentKind::Html {
            for body in inline_scripts(&input.body) {
                if outcome.truncated() {
                    break;
                }
                let sub = ExtractInput::new(
                    input.session_id,
                    input.url.clone(),
                    ContentKind::JavaScript,
                    body,
                );
                self.run_one_input(&sub, sink, &mut outcome);
            }
        }

        outcome
    }

    fn run_one_input(
        &self,
        input: &ExtractInput,
        sink: &mut impl TimingSink,
        outcome: &mut ExtractionOutcome,
    ) {
        // One shared parse per JavaScript resource, handed to every AST
        // extractor (PERF-1). Parse time is charged to the first AST
        // extractor that runs, so per-extractor timings stay comparable
        // in total even though the parse is no longer repeated.
        let parsed = if input.kind == ContentKind::JavaScript
            && self
                .extractors
                .iter()
                .any(|e| e.applies_to(input) && e.wants_js_ast())
        {
            let started = sink.enabled().then(Instant::now);
            let parsed = crate::js_parse::parse_js(&input.body, input.url.as_deref());
            if let (Some(started), Some(first)) = (
                started,
                self.extractors
                    .iter()
                    .find(|e| e.applies_to(input) && e.wants_js_ast()),
            ) {
                sink.record(first.name(), input.kind, started.elapsed());
            }
            parsed
        } else {
            None
        };
        let ast = parsed.as_ref().map(|p| &p.module);

        for extractor in self.extractors.iter().filter(|e| e.applies_to(input)) {
            if outcome.truncated() {
                break;
            }
            let (findings, panicked) = extract_one(extractor.as_ref(), input, ast, sink);
            if panicked {
                outcome.panicked_extractors.push(extractor.name());
            }
            outcome.absorb(findings);
        }
    }
}

/// Per-input findings bounds (BUG-3): one hostile or pathological resource
/// must not allocate unbounded findings. Generous against real bundles
/// (the SPA benchmark fixture yields ~1.7k findings per 11 files).
pub const MAX_FINDINGS_PER_INPUT: usize = 50_000;
/// Approximate byte bound companion to [`MAX_FINDINGS_PER_INPUT`]
/// (value + URL + plaintext lengths; evidence excerpts are bounded at
/// their own producers).
pub const MAX_FINDING_BYTES_PER_INPUT: usize = 64 * 1024 * 1024;

/// Inputs retained for the cross-input batch pass (ARCH-7), one vec
/// per registered extractor (`None` for extractors without a batch
/// pass). Created by [`ExtractorRegistry::batch_collector`], fed via
/// [`ExtractorRegistry::retain_for_batch`], consumed by
/// [`ExtractorRegistry::run_batch`].
#[derive(Debug, Default)]
pub struct BatchCollector {
    retained: Vec<Option<Vec<ExtractInput>>>,
}

impl BatchCollector {
    /// Whether nothing was retained for any batch extractor, so
    /// running the batch pass cannot produce findings.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.retained
            .iter()
            .all(|slot| slot.as_ref().is_none_or(Vec::is_empty))
    }
}

/// Findings from the batch pass plus its coverage facts.
#[derive(Debug, Default)]
pub struct BatchOutcome {
    pub findings: Vec<Finding>,
    /// Batch extractors whose panic was contained; their cross-input
    /// findings are absent and coverage is incomplete.
    pub panicked_extractors: Vec<&'static str>,
}

/// Findings from one registry run plus its coverage facts.
#[derive(Debug, Default)]
pub struct ExtractionOutcome {
    pub findings: Vec<Finding>,
    /// Extractors whose panic was contained for this input. Their
    /// findings are absent; coverage is incomplete.
    pub panicked_extractors: Vec<&'static str>,
    /// Findings dropped by the per-input cap. `> 0` means truncated.
    pub truncated_findings: usize,
    finding_bytes: usize,
}

impl ExtractionOutcome {
    /// Outcome carrying pre-produced findings (pipeline passthrough).
    #[must_use]
    pub fn from_findings(findings: Vec<Finding>) -> Self {
        Self {
            findings,
            ..Self::default()
        }
    }

    /// Whether the per-input cap dropped findings.
    #[must_use]
    pub fn truncated(&self) -> bool {
        self.truncated_findings > 0
    }

    /// Whether coverage of this input is known-incomplete.
    #[must_use]
    pub fn incomplete(&self) -> bool {
        self.truncated() || !self.panicked_extractors.is_empty()
    }

    fn absorb(&mut self, findings: Vec<Finding>) {
        for finding in findings {
            let bytes = finding.value.len()
                + finding.url.as_ref().map_or(0, String::len)
                + finding.plaintext.as_ref().map_or(0, String::len);
            if self.findings.len() >= MAX_FINDINGS_PER_INPUT
                || self.finding_bytes.saturating_add(bytes) > MAX_FINDING_BYTES_PER_INPUT
            {
                self.truncated_findings += 1;
                continue;
            }
            self.finding_bytes += bytes;
            self.findings.push(finding);
        }
    }
}

/// Receives one timing sample per extractor invocation. `ENABLED` is a
/// constant so the un-timed monomorphization has no runtime cost.
trait TimingSink {
    const ENABLED: bool;

    fn enabled(&self) -> bool {
        Self::ENABLED
    }

    fn record(&mut self, extractor: &'static str, kind: ContentKind, elapsed: Duration);
}

/// Zero-sized sink for the default path: never reads the clock, never records.
struct NoTiming;

impl TimingSink for NoTiming {
    const ENABLED: bool = false;

    fn record(&mut self, _extractor: &'static str, _kind: ContentKind, _elapsed: Duration) {}
}

impl TimingSink for ExtractorTimings {
    const ENABLED: bool = true;

    fn record(&mut self, extractor: &'static str, kind: ContentKind, elapsed: Duration) {
        ExtractorTimings::record(self, extractor, kind, elapsed);
    }
}

/// Run one extractor, timing it only when the sink is enabled, tagging its
/// findings with the detector name, and containing any panic to this
/// resource (an extractor bug on hostile input must not take the scan
/// down; the caller records the coverage hole). Returns the findings and
/// whether a panic was contained.
fn extract_one<S: TimingSink>(
    extractor: &dyn Extractor,
    input: &ExtractInput,
    ast: Option<&swc_core::ecma::ast::Module>,
    sink: &mut S,
) -> (Vec<Finding>, bool) {
    let started = S::ENABLED.then(Instant::now);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        extractor.extract_with_js_ast(input, ast)
    }));
    if let Some(started) = started {
        sink.record(extractor.name(), input.kind, started.elapsed());
    }
    match result {
        Ok(mut findings) => {
            for finding in &mut findings {
                finding.detectors.push(extractor.name().to_owned());
            }
            (findings, false)
        }
        Err(_) => (Vec::new(), true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use webrev_core::{Confidence, FindingKind, Provenance, SessionId, Source};

    struct FakeExtractor {
        name: &'static str,
        priority: u8,
        kinds: &'static [ContentKind],
        findings: usize,
    }

    impl FakeExtractor {
        fn new(name: &'static str, kinds: &'static [ContentKind], findings: usize) -> Self {
            Self {
                name,
                priority: 50,
                kinds,
                findings,
            }
        }
    }

    impl Extractor for FakeExtractor {
        fn name(&self) -> &'static str {
            self.name
        }

        fn priority(&self) -> u8 {
            self.priority
        }

        fn applies_to(&self, input: &ExtractInput) -> bool {
            self.kinds.contains(&input.kind)
        }

        fn extract(&self, input: &ExtractInput) -> Vec<Finding> {
            (0..self.findings)
                .map(|i| {
                    Finding::new(
                        input.session_id,
                        FindingKind::Endpoint,
                        input.url.clone(),
                        format!("{}-{i}", self.name),
                        Confidence::Low,
                        Provenance::new(Source::JsAst, None),
                    )
                })
                .collect()
        }
    }

    fn input(kind: ContentKind, body: &str) -> ExtractInput {
        ExtractInput::new(
            SessionId::new(),
            Some("https://t.test/x".into()),
            kind,
            body,
        )
    }

    #[test]
    fn defaults_are_priority_ordered() {
        let reg = ExtractorRegistry::with_defaults();
        let names = reg.names();
        // Descending priority: js-ast (90), html (80), js-regex (70),
        // secret (65), sourcemap (60), tech (55), graphql (52), nextjs/nuxt (51),
        // routes (50), params (48), config (47), manifest (45), buckets (44),
        // jwt (43), dom-sinks (42), csp (41), ghost (40), wasm (39).
        assert_eq!(
            names,
            vec![
                "js-ast",
                "html",
                "js-regex",
                "secret",
                "sourcemap",
                "tech",
                "graphql",
                "nextjs",
                "nuxt",
                "routes",
                "params",
                "config",
                "manifest",
                "buckets",
                "jwt",
                "dom-sinks",
                "csp",
                "ghost",
                "wasm"
            ]
        );
    }

    /// Found by fuzzing: an unterminated string followed by a `/` made swc's
    /// lexer trip an internal assertion in builds with debug assertions.
    /// Hostile input must degrade to "unparseable", never unwind.
    #[test]
    fn lexer_assertion_input_is_contained() {
        let hostile = "import\"\n=======\n/";
        let reg = ExtractorRegistry::with_defaults();
        let url = Some("https://fuzz.test/m0.js".to_owned());
        let input = ExtractInput::new(
            webrev_core::SessionId::new(),
            url,
            ContentKind::JavaScript,
            hostile,
        );
        let _ = reg.run(&input);

        let modules = vec![input];
        let _ = DomSinkExtractor::extract_modules(&modules);
    }

    #[test]
    fn disabled_timing_records_nothing() {
        let mut reg = ExtractorRegistry::new();
        reg.register(Box::new(FakeExtractor::new(
            "fake",
            &[ContentKind::Html],
            1,
        )));

        let findings = reg.run(&input(ContentKind::Html, "<p>x</p>"));
        assert_eq!(findings.len(), 1);
        assert!(
            reg.timings().is_none(),
            "disabled timing must not expose a report"
        );
    }

    /// The disabled sink is a compile-time no-op: even a probe sink that would
    /// count records stays untouched because `ENABLED` is `false`.
    #[test]
    fn disabled_sink_never_records() {
        struct Probe {
            records: usize,
        }
        impl TimingSink for Probe {
            const ENABLED: bool = false;
            fn record(&mut self, _: &'static str, _: ContentKind, _: Duration) {
                self.records += 1;
            }
        }

        let extractor = FakeExtractor::new("fake", &[ContentKind::Json], 0);
        let mut probe = Probe { records: 0 };
        let _ = extract_one(
            &extractor,
            &input(ContentKind::Json, "{}"),
            None,
            &mut probe,
        );
        assert_eq!(probe.records, 0);
    }

    #[test]
    fn enabled_timing_aggregates_across_contents() {
        let mut reg = ExtractorRegistry::new();
        reg.register(Box::new(FakeExtractor::new(
            "any",
            &[ContentKind::Html, ContentKind::JavaScript],
            0,
        )));
        reg.register(Box::new(FakeExtractor::new(
            "js-only",
            &[ContentKind::JavaScript],
            0,
        )));
        reg.enable_timing();

        let _ = reg.run(&input(ContentKind::Html, "<script>let a = 1;</script>"));
        let _ = reg.run(&input(ContentKind::JavaScript, "let b = 2;"));

        let timings = reg.timings().expect("timing enabled");
        let entries = timings.entries();

        // "any" ran on the HTML document and on its inline script (JavaScript),
        // plus once on the standalone JavaScript content.
        let any_html = entries
            .iter()
            .find(|e| e.extractor == "any" && e.kind == ContentKind::Html)
            .expect("any/html");
        assert_eq!(any_html.calls, 1);
        let any_js = entries
            .iter()
            .find(|e| e.extractor == "any" && e.kind == ContentKind::JavaScript)
            .expect("any/js");
        assert_eq!(any_js.calls, 2);

        // The JS-only extractor never sees the HTML document itself, only the
        // inline script and the standalone JS content.
        let js_only = entries
            .iter()
            .find(|e| e.extractor == "js-only")
            .expect("js-only");
        assert_eq!(js_only.kind, ContentKind::JavaScript);
        assert_eq!(js_only.calls, 2);

        assert!(!timings.is_empty());
        let lines = timings.lines();
        assert!(lines[0].starts_with("extractor timing:"));
        assert!(lines.last().unwrap().contains("5 calls"), "{lines:?}");
    }

    struct PanickingExtractor;
    impl Extractor for PanickingExtractor {
        fn name(&self) -> &'static str {
            "panicky"
        }
        fn priority(&self) -> u8 {
            60
        }
        fn applies_to(&self, _input: &ExtractInput) -> bool {
            true
        }
        fn extract(&self, _input: &ExtractInput) -> Vec<Finding> {
            panic!("extractor exploded on hostile input")
        }
    }

    #[test]
    fn extractor_panic_is_contained_and_reported() {
        let mut reg = ExtractorRegistry::new();
        reg.register(Box::new(PanickingExtractor));
        reg.register(Box::new(FakeExtractor::new(
            "ok",
            &[ContentKind::JavaScript],
            2,
        )));
        let outcome = reg.run_outcome(&input(ContentKind::JavaScript, "x"));
        assert_eq!(outcome.findings.len(), 2, "other extractors still run");
        assert_eq!(outcome.panicked_extractors, vec!["panicky"]);
        assert!(outcome.incomplete());
    }

    #[test]
    fn findings_cap_truncates_and_reports() {
        let mut reg = ExtractorRegistry::new();
        reg.register(Box::new(FakeExtractor::new(
            "flood",
            &[ContentKind::JavaScript],
            MAX_FINDINGS_PER_INPUT + 25,
        )));
        let outcome = reg.run_outcome(&input(ContentKind::JavaScript, "x"));
        assert_eq!(outcome.findings.len(), MAX_FINDINGS_PER_INPUT);
        assert_eq!(outcome.truncated_findings, 25);
        assert!(outcome.truncated() && outcome.incomplete());
    }

    #[test]
    fn under_cap_is_unchanged() {
        let mut reg = ExtractorRegistry::new();
        reg.register(Box::new(FakeExtractor::new(
            "few",
            &[ContentKind::JavaScript],
            3,
        )));
        let outcome = reg.run_outcome(&input(ContentKind::JavaScript, "x"));
        assert_eq!(outcome.findings.len(), 3);
        assert!(!outcome.incomplete());
    }

    /// TECH-6: source-map originals are `.ts`/`.tsx`; module-only parsing
    /// used to lose their DOM-XSS flows entirely (regex Low lead at best).
    #[test]
    fn ts_and_tsx_sources_yield_traced_dom_xss_flows() {
        let reg = ExtractorRegistry::with_defaults();
        for (url, body) in [
            (
                "webpack://./src/view.ts",
                "const el: HTMLElement = document.body; el.innerHTML = location.hash;",
            ),
            (
                "webpack://./src/App.tsx",
                "type Props = { html: string }; \
                 export const App = (p: Props) => <div dangerouslySetInnerHTML={{ __html: location.hash }} />;",
            ),
            (
                "https://t.test/legacy.js",
                "with (document) { body.innerHTML = location.hash; }",
            ),
        ] {
            let input = ExtractInput::new(
                SessionId::new(),
                Some(url.into()),
                ContentKind::JavaScript,
                body,
            );
            let findings = reg.run(&input);
            assert!(
                findings.iter().any(|f| f.value.starts_with("DOM XSS:")
                    && f.confidence == Confidence::High),
                "{url}: expected traced flow, got {:?}",
                findings.iter().map(|f| &f.value).collect::<Vec<_>>()
            );
        }
    }

    /// Invalid JS must stay on the regex fallback: no traced (High/Medium
    /// AST) flow may be invented by a later grammar recovering.
    #[test]
    fn invalid_js_never_yields_traced_flow() {
        let reg = ExtractorRegistry::with_defaults();
        for url in [
            "https://t.test/a.js",
            "webpack://./src/a.ts",
            "webpack://./src/a.tsx",
        ] {
            let input = ExtractInput::new(
                SessionId::new(),
                Some(url.into()),
                ContentKind::JavaScript,
                "const x = ; el.innerHTML = location.hash;",
            );
            let findings = reg.run(&input);
            assert!(
                !findings.iter().any(|f| f.value.starts_with("DOM XSS:")),
                "{url}: invented flow in {:?}",
                findings.iter().map(|f| &f.value).collect::<Vec<_>>()
            );
        }
    }
}
