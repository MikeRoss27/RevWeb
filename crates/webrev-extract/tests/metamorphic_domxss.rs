//! Metamorphic tests for the static DOM-XSS taint detector (TECH-10).
//!
//! Instead of asserting individual snippets, these tests assert
//! *relations* that must hold for every generated template
//! (source × propagation × sink):
//!
//! 1. **Taint introduction**: replacing a clean literal with a source in an
//!    otherwise identical snippet must make a traced flow appear.
//! 2. **Sanitization**: wrapping the tainted value in `DOMPurify.sanitize`
//!    must make the flow disappear.
//! 3. **Contextual encoding**: `encodeURIComponent` must remove the flow
//!    for HTML sinks but keep it for code/navigation sinks.
//! 4. **Renaming**: renaming the intermediate variable must not change
//!    the verdict.
//!
//! The templates deliberately cover the propagation forms of TECH-1
//! (ternary, optional chain, await, compound assignment, computed member)
//! and TECH-3 (destructuring, heap property, array push/index,
//! `JSON.parse`, spread, `Object.assign`), so this suite locks those
//! gains in: a regression in any form fails here even if no hand-written
//! unit test covers that exact combination.
//!
//! Deterministic and offline: fixed template tables, no randomness, no
//! corpus files. Runs the full default registry, like the external corpus
//! harness, and only counts traced `DOM XSS:` flows (regex "unverified
//! source" leads are not flows).

use webrev_core::SessionId;
use webrev_extract::{ContentKind, ExtractInput, ExtractorRegistry};

fn has_flow(registry: &ExtractorRegistry, js: &str) -> bool {
    let input = ExtractInput::new(
        SessionId::new(),
        Some("fixture://metamorphic/app.js".to_owned()),
        ContentKind::JavaScript,
        js,
    );
    registry
        .run(&input)
        .iter()
        .any(|finding| finding.value.starts_with("DOM XSS:"))
}

/// Attacker-controllable source expressions (direct and conditional tiers).
const SOURCES: &[&str] = &[
    "location.hash",
    "document.cookie",
    "localStorage.getItem('k')",
    "window.name",
];

/// Sink templates; `{v}` is the value expression. The second element is
/// whether the sink interprets the value as HTML (contextual encoding
/// neutralises it) as opposed to code/navigation (it does not).
const SINKS: &[(&str, bool)] = &[
    ("el.innerHTML = {v};", true),
    ("el.outerHTML = {v};", true),
    ("frame.srcdoc = {v};", true),
    ("document.write({v});", true),
    ("el.insertAdjacentHTML('beforeend', {v});", true),
    ("$('#x').html({v});", true),
    ("eval({v});", false),
    ("setTimeout({v}, 0);", false),
    ("a.href = {v};", false),
    ("location.href = {v};", false),
];

/// Propagation templates: given a value expression and a variable name,
/// produce `(setup, value)` where `value` is what reaches the sink.
/// `{s}` = source/clean expression, `{x}` = variable name.
const PROPAGATIONS: &[(&str, &str)] = &[
    // identity
    ("", "{s}"),
    // through a variable
    ("const {x} = {s};", "{x}"),
    // concatenation
    ("const {x} = '<b>' + {s} + '</b>';", "{x}"),
    // template literal
    ("const {x} = `<b>${{s}}</b>`;", "{x}"),
    // ternary (TECH-1)
    ("const {x} = cond ? {s} : 'fallback';", "{x}"),
    // optional chain + method (TECH-1)
    ("const {x} = ({s})?.slice(1);", "{x}"),
    // compound assignment (TECH-1)
    ("let {x} = 'pre'; {x} += {s};", "{x}"),
    // destructuring from a container (TECH-3)
    ("const {{ p: {x} }} = {{ p: {s} }};", "{x}"),
    ("const [{x}] = [{s}];", "{x}"),
    // heap property write/read (TECH-3)
    ("const o = {{}}; o.p = {s}; const {x} = o.p;", "{x}"),
    // array push/index (TECH-3)
    ("const arr = []; arr.push({s}); const {x} = arr[0];", "{x}"),
    // JSON round-trip (TECH-3)
    ("const {x} = JSON.parse(JSON.stringify({s}));", "{x}"),
    // spread / Object.assign (TECH-3)
    ("const o = {{ ...{{ p: {s} }} }}; const {x} = o.p;", "{x}"),
    (
        "const o = Object.assign({{}}, {{ p: {s} }}); const {x} = o.p;",
        "{x}",
    ),
];

fn render(template: &str, source: &str, var: &str) -> String {
    template
        .replace("{s}", source)
        .replace("{x}", var)
        .replace("{{", "{")
        .replace("}}", "}")
}

fn snippet(setup: &str, value: &str, sink: &str) -> String {
    format!("{setup} {}", sink.replace("{v}", value))
}

#[test]
fn metamorphic_taint_introduction_and_sanitization() {
    let registry = ExtractorRegistry::with_defaults();
    let mut checked = 0usize;
    let mut failures: Vec<String> = Vec::new();

    for source in SOURCES {
        for (setup_t, value_t) in PROPAGATIONS {
            for (sink, is_html) in SINKS {
                // Tainted version: flow must appear.
                let tainted = snippet(
                    &render(setup_t, source, "value"),
                    &render(value_t, source, "value"),
                    sink,
                );
                // Clean version: same shape, literal instead of source.
                let clean = snippet(
                    &render(setup_t, "'static'", "value"),
                    &render(value_t, "'static'", "value"),
                    sink,
                );
                // Sanitized version: DOMPurify around the sink value.
                let sanitized = snippet(
                    &render(setup_t, source, "value"),
                    &format!("DOMPurify.sanitize({})", render(value_t, source, "value")),
                    sink,
                );
                // Contextually encoded version.
                let encoded = snippet(
                    &render(setup_t, source, "value"),
                    &format!("encodeURIComponent({})", render(value_t, source, "value")),
                    sink,
                );
                // Renamed variable: verdict must not change.
                let renamed = snippet(
                    &render(setup_t, source, "renamedValue"),
                    &render(value_t, source, "renamedValue"),
                    sink,
                );

                checked += 1;
                if !has_flow(&registry, &tainted) {
                    failures.push(format!("tainted but no flow: {tainted}"));
                }
                if has_flow(&registry, &clean) {
                    failures.push(format!("clean but flow: {clean}"));
                }
                if has_flow(&registry, &sanitized) {
                    failures.push(format!("sanitized but flow: {sanitized}"));
                }
                if *is_html && has_flow(&registry, &encoded) {
                    failures.push(format!("encoded into HTML sink but flow: {encoded}"));
                }
                if !*is_html && !has_flow(&registry, &encoded) {
                    failures.push(format!(
                        "encoded into code/navigation sink but no flow: {encoded}"
                    ));
                }
                if has_flow(&registry, &renamed) != has_flow(&registry, &tainted) {
                    failures.push(format!("renaming changed verdict: {renamed}"));
                }
            }
        }
    }

    assert!(
        failures.is_empty(),
        "{} metamorphic failures over {checked} templates:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Await propagation needs an async context, so it gets its own template
/// family instead of fitting the table above.
#[test]
fn metamorphic_await_propagation() {
    let registry = ExtractorRegistry::with_defaults();
    for source in SOURCES {
        let tainted = format!(
            "async function render() {{ const value = await {source}; el.innerHTML = value; }}"
        );
        let clean =
            "async function render() { const value = await 'static'; el.innerHTML = value; }";
        assert!(has_flow(&registry, &tainted), "no flow: {tainted}");
        assert!(!has_flow(&registry, clean), "unexpected flow: {clean}");
    }
}

/// Computed-member sink/source forms (TECH-1) under the same relations.
#[test]
fn metamorphic_computed_member_forms() {
    let registry = ExtractorRegistry::with_defaults();
    for js in [
        "el['innerHTML'] = location['hash'];",
        "el.innerHTML += location.hash;",
        "let value = 'pre'; value += location.hash; el.innerHTML = value;",
    ] {
        assert!(has_flow(&registry, js), "no flow: {js}");
        let clean = js
            .replace("location['hash']", "'static'")
            .replace("location.hash", "'static'");
        assert!(!has_flow(&registry, &clean), "unexpected flow: {clean}");
    }
}
