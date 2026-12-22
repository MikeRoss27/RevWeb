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
    // routes (50), params (48), header-names/config (47), manifest (45), buckets (44),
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
            "header-names",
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
