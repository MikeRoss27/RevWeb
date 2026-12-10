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

    /// Run every applicable extractor against `input` and concatenate their
    /// findings (deduplication is the pipeline's responsibility).
    ///
    /// For HTML inputs this also cascades into the inline `<script>` bodies,
    /// running the JavaScript extractors on each so endpoints and source-map
    /// comments embedded in the page are not missed.
    #[must_use]
    pub fn run(&self, input: &ExtractInput) -> Vec<Finding> {
        match &self.timing {
            Some(timing) => {
                let mut timing = timing
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                self.run_with(input, &mut *timing)
            }
            None => self.run_with(input, &mut NoTiming),
        }
    }

    /// Shared extraction loop. `sink` decides whether timings are recorded;
    /// with [`NoTiming`] the compiler folds the branch, clock read and call
    /// away entirely.
    fn run_with(&self, input: &ExtractInput, sink: &mut impl TimingSink) -> Vec<Finding> {
        let mut findings: Vec<Finding> = Vec::new();
        for extractor in self.extractors.iter().filter(|e| e.applies_to(input)) {
            findings.extend(extract_one(extractor.as_ref(), input, sink));
        }

        if input.kind == ContentKind::Html {
            for body in inline_scripts(&input.body) {
                let sub = ExtractInput::new(
                    input.session_id,
                    input.url.clone(),
                    ContentKind::JavaScript,
                    body,
                );
                for extractor in self.extractors.iter().filter(|e| e.applies_to(&sub)) {
                    findings.extend(extract_one(extractor.as_ref(), &sub, sink));
                }
            }
        }

        findings
    }
}

/// Receives one timing sample per extractor invocation. `ENABLED` is a
/// constant so the un-timed monomorphization has no runtime cost.
trait TimingSink {
    const ENABLED: bool;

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

/// Run one extractor, timing it only when the sink is enabled, and tag its
/// findings with the detector name.
fn extract_one<S: TimingSink>(
    extractor: &dyn Extractor,
    input: &ExtractInput,
    sink: &mut S,
) -> Vec<Finding> {
    let started = S::ENABLED.then(Instant::now);
    let mut findings = extractor.extract(input);
    if let Some(started) = started {
        sink.record(extractor.name(), input.kind, started.elapsed());
    }
    for finding in &mut findings {
        finding.detectors.push(extractor.name().to_owned());
    }
    findings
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
        let _ = extract_one(&extractor, &input(ContentKind::Json, "{}"), &mut probe);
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
}
