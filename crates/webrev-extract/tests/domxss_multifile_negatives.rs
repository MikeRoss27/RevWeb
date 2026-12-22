use serde_json::Value;
use webrev_core::SessionId;
use webrev_extract::{extractors::DomSinkExtractor, ContentKind, ExtractInput, Extractor};

/// Maintainer-authored negatives: any verified `DOM XSS:` flow,
/// single-file or linked across modules, is a false positive. The
/// unverified-caller tier (PR3 #76) is a `Low` candidate whose
/// caller is unknown per file, so it is counted separately and
/// pinned to the two cases whose exported sink function is exactly
/// that shape; it is never pooled with verified flows.
#[test]
fn multifile_negatives_produce_no_dom_xss_flow() {
    let manifest = format!(
        "{}/../../benchmarks/external-domxss/multifile-negatives-v1/cases.jsonl",
        env!("CARGO_MANIFEST_DIR")
    );
    let input = std::fs::read_to_string(manifest).expect("read negative set");
    let extractor = DomSinkExtractor::new();
    let (mut cases, mut false_positives, mut unverified) = (0usize, Vec::new(), Vec::new());
    for line in input.lines() {
        let case: Value = serde_json::from_str(line).expect("valid JSON line");
        let id = case["id"].as_str().expect("id");
        assert_eq!(case["label"], "negative", "{id}");
        let session = SessionId::new();
        let modules: Vec<_> = case["files"]
            .as_object()
            .expect("files")
            .iter()
            .filter(|(path, _)| {
                std::path::Path::new(path)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("js"))
            })
            .map(|(path, source)| {
                ExtractInput::new(
                    session,
                    Some(format!("https://negatives.test/{id}/{path}")),
                    ContentKind::JavaScript,
                    source.as_str().expect("string source"),
                )
            })
            .collect();
        let mut flows: Vec<String> = modules
            .iter()
            .flat_map(|module| extractor.extract(module))
            .chain(DomSinkExtractor::extract_modules(&modules))
            .map(|finding| finding.value)
            .filter(|value| value.starts_with("DOM XSS:"))
            .collect();
        flows.sort();
        flows.dedup();
        cases += 1;
        let (candidates, verified): (Vec<_>, Vec<_>) = flows.into_iter().partition(|value| {
            value.starts_with("DOM XSS: function parameter (unverified caller)")
        });
        if !candidates.is_empty() {
            unverified.push(id.to_owned());
        }
        if !verified.is_empty() {
            false_positives.push(format!("{id}: {verified:?}"));
        }
    }
    eprintln!(
        "multi-file DOM XSS negatives (maintainer-authored): cases={cases} flagged={} unverified_candidates={unverified:?}",
        false_positives.len()
    );
    assert_eq!(cases, 20);
    assert!(
        false_positives.is_empty(),
        "false positives: {false_positives:#?}"
    );
    // Pinned, not pooled: the exported sink functions in these two
    // cases are called only from another module (with a literal /
    // in the unused position), so per file they are unverified
    // candidates by design (#76). Any new unverified candidate in
    // this set fails here instead of hiding in the tier.
    assert_eq!(
        unverified,
        ["sink-uses-other-parameter", "uncalled-sink-function"]
    );
}
