// crates/webrev-extract/src/extractors/metadata/domsinks.rs
//! Flags client-side DOM-XSS exposure in JavaScript, with evidence of a
//! *dataflow path* from an attacker-controllable source into a dangerous sink
//! rather than the mere presence of a sink.
//!
//! # Two passes
//!
//! 1. **Static taint pass (swc AST, [`Source::JsAst`]).** A lightweight,
//!    *intra-procedural* taint tracker walks the module and reports flows of
//!    the form `source -> sink` (e.g. `DOM XSS: location.hash -> el.innerHTML`).
//!    Taint propagates through variables, concatenation/template literals,
//!    ternaries, optional chaining, `await`, sequence and assignment
//!    expressions, compound assignment (`x += tainted` never erases taint),
//!    computed members with literal keys (`el['innerHTML']`), unknown
//!    function/method calls, and a bounded heap model (object/array
//!    properties, destructuring, spread, `Object.assign`, `JSON.parse`,
//!    `arr.push`/`arr[i]`; see `taint::heap`). Forms whose result cannot
//!    carry the text (`typeof`, comparisons, arithmetic, `.length`, ...)
//!    stay clean.
//!    - **Sources, by controllability tier:** direct (`location`,
//!      `location.href`/`search`/`hash`/`pathname`,
//!      `document.URL`/`documentURI`/`baseURI`, `postMessage` handler
//!      `event.data`) and conditional (`document.cookie`/`referrer`,
//!      `window.name`, `localStorage`/`sessionStorage` reads,
//!      `history.state`, and recognizable form-value reads seeded as
//!      `form.value`, PR3 #72: `document.getElementById(…)`/
//!      `querySelector(…)`/`querySelectorAll(…)[i]` `.value`,
//!      `document.forms[…].elements[…].value`, `form.<field>.value`
//!      on a form-named binding, `event.target.value` inside a
//!      `submit`/`input`/`change` handler, `FormData.get(…)`, and
//!      jQuery `$(…).val()` getter — never a generic `config.value`).
//!      Direct source → sink flows are `High`
//!      confidence; laundered values and conditional sources are `Medium`.
//!    - **Sinks:** assignment to `.innerHTML`/`.outerHTML`/`.srcdoc`,
//!      `document.write(`/`writeln(`, `eval(`, `new Function(`,
//!      string `setTimeout`/`setInterval`, `.insertAdjacentHTML(`,
//!      `.setHTMLUnsafe(`, jQuery `.html()`/insertion methods/`$(...)`,
//!      event-handler attributes, `setAttribute` with a dangerous
//!      attribute, navigation assignment (`.href`, form `.action`,
//!      `.formAction`, frame/script `.src`, `location.assign`/`replace`,
//!      `window.open`), and React `dangerouslySetInnerHTML` `{__html: …}`.
//!    - **Sanitizers are contextual.** Full HTML sanitizers
//!      (`DOMPurify.sanitize`, `sanitizeHtml`, js-xss `xss`/`filterXSS`,
//!      a `<`/`>` entity-encoding replace chain) clear taint. Contextual
//!      encoders (`encodeURIComponent`, `_.escape`, `he.encode`,
//!      `escapeHtml`, Trusted Types `createHTML`, metacharacter-free
//!      regex extraction) mark the value HTML-safe only: still reported
//!      into code (`eval`, handlers) and navigation sinks. A literal
//!      navigation prefix (`'/redirect?to=' + tainted`) likewise only
//!      clears navigation sinks. A home-grown `sanitize()` is not
//!      recognised by name alone. A `message` handler with a strong
//!      origin guard and early exit (`if (e.origin !== 'https://ok')
//!      return;`, whitelist `includes`) does not seed `event.data`;
//!      weak checks (`startsWith`/`includes`/regex on the origin) do.
//!
//! 2. **Regex fallback ([`Source::JsRegex`]).** To keep recall on minified or
//!    unparseable code, every sink *pattern* is still matched textually; a sink
//!    for which the taint pass traced no source is emitted as a `Low`
//!    "unverified source" lead (unless it falls inside a traced flow, in which
//!    case the higher-confidence AST finding already covers it, or a
//!    recognised sanitizer wraps it). `WebAssembly.*` / `*.wasm` references
//!    and `postMessage` receiver origin-check analysis (strong/weak/none,
//!    recognised structurally in the handler body) are retained here.
//!
//! # Limitations (deliberately conservative — these are leads, not proofs)
//!
//! Ordinary extraction is intra-procedural and single-file. The separate
//! [`DomSinkExtractor::extract_modules`] batch pass links explicit ES-module
//! value/function imports (including `ns.name` of namespace imports and
//! `export {..} from` / `export * from` re-exports) across already collected files,
//! with bounded work and static candidates only. Export summaries require
//! straight-line initialization; module control flow is not modeled. The
//! TECH-4 callable registry summarizes bounded bodies of function
//! declarations, assigned arrows/function expressions, object-literal
//! and class methods/constructors, member assignments and aliases —
//! param→sink, param→return and source→return — resolving exact
//! paths, computed dispatch on a known owner (`handlers[type](x)`,
//! union with degraded confidence) and unique method names on unknown
//! receivers, within one file and across explicit module imports.
//! Async summaries materialise on `await`/`.then`; generators, `this.*`
//! state across methods, captured mutable outer state and unknown
//! callbacks are not modeled, intermediate element variables
//! (`const i = document.querySelector('input'); i.value`, issue #73)
//! do not seed `form.value` yet, and an unknown call's result is
//! conservatively tainted when an argument is. Traced flows carry a
//! calibrated, explainable confidence score (TECH-11) whose level
//! preserves the historical High/Medium rule.
//! The heap model is per-binding and property-name based: aliasing through
//! function calls, dynamic keys beyond a wildcard, and mutations escaping
//! a function body are approximated conservatively. Guard analysis is
//! limited to the `postMessage` origin guard above; other validation
//! guards (regex/allowlist checks before a sink) are not modeled, so a
//! guarded flow can still be reported as a candidate. Scope lookup is
//! lexical but generous: an inner closure can see an outer scope's tainted
//! variables.

mod ast;
mod modules;
mod sinks;
mod sources;
mod taint;

use crate::traits::{ContentKind, ExtractInput, Extractor};
use regex::Regex;
use sinks::{FALLBACK_SINK_PATTERNS, NAVIGATION_SINK_HINT, TAINT_SINK_HINTS, WASM_PATTERNS};
use sources::{MESSAGE_PATTERNS, TAINT_SOURCE_HINTS};
use std::collections::BTreeSet;
use swc_core::ecma::visit::VisitWith;
use webrev_core::{Confidence, Finding, FindingKind, Provenance, SessionId, Source};

/// Cap on the handler-body window scanned for an `origin` check.
const ORIGIN_WINDOW: usize = 8192;

/// Strength of a `postMessage` handler's origin check, recognised
/// structurally rather than by the mere presence of the word `origin`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OriginCheck {
    /// Exact comparison (`e.origin !== 'https://ok'`) or whitelist
    /// membership (`ALLOWED.includes(e.origin)`).
    Strong,
    /// Substring/prefix/regex check on the origin string
    /// (`e.origin.startsWith(...)`, `.includes(...)`, `.match(...)`):
    /// bypassable, e.g. `https://ok.evil.com`.
    Weak,
    /// No origin check found.
    None,
}

/// Extract the handler body starting near `start`: from the first `{`
/// to its matching `}` (quote-aware, capped), or a short window for
/// expression-bodied handlers.
fn handler_window(body: &str, start: usize) -> &str {
    let rest = &body[start..];
    let Some(open) = rest.find('{') else {
        let mut end = rest.len().min(512);
        while end > 0 && !rest.is_char_boundary(end) {
            end -= 1;
        }
        return &rest[..end];
    };
    if open > 512 {
        // The first brace is too far away to be this handler's body.
        let mut end = rest.len().min(512);
        while end > 0 && !rest.is_char_boundary(end) {
            end -= 1;
        }
        return &rest[..end];
    }
    let bytes = rest.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut i = open;
    while i < bytes.len().min(open + ORIGIN_WINDOW) {
        let c = bytes[i];
        match quote {
            Some(q) => {
                if c == b'\\' {
                    i += 1;
                } else if c == q {
                    quote = None;
                }
            }
            None => match c {
                b'\'' | b'"' | b'`' => quote = Some(c),
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return &rest[..=i];
                    }
                }
                _ => {}
            },
        }
        i += 1;
    }
    let mut end = rest.len().min(open + ORIGIN_WINDOW);
    while end > 0 && !rest.is_char_boundary(end) {
        end -= 1;
    }
    &rest[..end]
}

/// Classify the origin check inside a handler window. Strong patterns:
/// `.origin` compared with `===`/`!==`/`==`/`!=` (either side), or
/// passed to a whitelist `.includes(...)`/`.indexOf(...)`. Weak
/// patterns: string methods called *on* the origin. Anything else that
/// merely mentions `origin` is not a check.
fn classify_origin_check(window: &str) -> OriginCheck {
    let lower = window.to_ascii_lowercase();
    let mut weak = false;
    let mut search_from = 0usize;
    while let Some(found) = lower[search_from..].find(".origin") {
        let at = search_from + found;
        let after = lower[at + ".origin".len()..].trim_start();
        let before = lower[..at].trim_end();
        // Weak: regex test against the origin (`/ok/.test(e.origin)`).
        if before.contains(".test(") {
            if let Some(call_at) = before.rfind(".test(") {
                if !before[call_at..].contains(')') {
                    weak = true;
                }
            }
        }
        // Weak: method call on the origin string itself.
        if after.starts_with(".startswith(")
            || after.starts_with(".includes(")
            || after.starts_with(".indexof(")
            || after.starts_with(".match(")
            || after.starts_with(".search(")
        {
            weak = true;
        }
        // Strong: exact comparison on either side.
        if after.starts_with("===")
            || after.starts_with("!==")
            || after.starts_with("==")
            || after.starts_with("!=")
            || before.ends_with("===")
            || before.ends_with("!==")
            || before.ends_with("==")
            || before.ends_with("!=")
        {
            return OriginCheck::Strong;
        }
        // Strong: whitelist membership, `ALLOWED.includes(e.origin)` —
        // the origin is the argument, not the receiver. The text before
        // `.origin` ends with the receiver expression and `(` plus the
        // event parameter name.
        if (before.contains(".includes(") || before.contains(".indexof("))
            && !before.ends_with(".origin")
        {
            // Ensure the includes/indexOf call is the innermost one
            // before this occurrence (no closing paren since it opened).
            let call_at = before.rfind(".includes(").max(before.rfind(".indexof("));
            if let Some(call_at) = call_at {
                if !before[call_at..].contains(')') {
                    return OriginCheck::Strong;
                }
            }
        }
        search_from = at + ".origin".len();
    }
    if weak {
        OriginCheck::Weak
    } else {
        OriginCheck::None
    }
}

/// DOM-sink taint / postMessage / wasm extractor.
pub struct DomSinkExtractor {
    sink_patterns: Vec<(Regex, &'static str)>,
    wasm_patterns: Vec<(Regex, &'static str)>,
    message: Vec<Regex>,
    navigation_sink_hint: Regex,
}

impl DomSinkExtractor {
    /// Build the extractor.
    ///
    /// # Panics
    ///
    /// Never at runtime: all patterns are constants verified by the
    /// `patterns_compile` unit test.
    #[must_use]
    pub fn new() -> Self {
        let sink_patterns = FALLBACK_SINK_PATTERNS
            .iter()
            .map(|(re, label)| (Regex::new(re).expect("sink pattern is valid"), *label))
            .collect();
        let wasm_patterns = WASM_PATTERNS
            .iter()
            .map(|(re, label)| (Regex::new(re).expect("wasm pattern is valid"), *label))
            .collect();
        let message = MESSAGE_PATTERNS
            .iter()
            .map(|re| Regex::new(re).expect("message pattern is valid"))
            .collect();
        let navigation_sink_hint =
            Regex::new(NAVIGATION_SINK_HINT).expect("navigation sink hint is valid");
        Self {
            sink_patterns,
            wasm_patterns,
            message,
            navigation_sink_hint,
        }
    }
}

impl Default for DomSinkExtractor {
    fn default() -> Self {
        Self::new()
    }
}

/// A whitespace-collapsed snippet of source starting at `start`, bounded to the
/// current statement (stops at the first `;` or newline, or 96 chars). Bounding
/// to the statement keeps repeated identical sinks deduplicating cleanly.
fn snippet(body: &str, start: usize) -> String {
    let window: String = body[start..]
        .chars()
        .take(96)
        .take_while(|&c| c != ';' && c != '\n')
        .collect();
    window.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// ASCII case-insensitive substring search without allocating a lowercase
/// copy of the full (often minified) bundle.
fn contains_ascii_case_insensitive(body: &str, needle: &str) -> bool {
    body.as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

/// Skip only the expensive taint AST walk when the text cannot contain both a
/// modeled source and modeled sink. This gate is recall-preserving by design:
/// false positives keep the AST parse; only absence of every broad source or
/// sink hint skips it. The regex fallback and its independent analyses always
/// run regardless of this decision.
fn should_run_taint_ast(
    body: &str,
    message_patterns: &[Regex],
    navigation_sink_hint: &Regex,
) -> bool {
    let has_source = TAINT_SOURCE_HINTS
        .iter()
        .any(|hint| contains_ascii_case_insensitive(body, hint))
        || message_patterns
            .iter()
            .any(|pattern| pattern.is_match(body));
    has_source
        && (TAINT_SINK_HINTS
            .iter()
            .any(|hint| contains_ascii_case_insensitive(body, hint))
            || navigation_sink_hint.is_match(body))
}

fn sanitizer_wraps_sink(body: &str, start: usize, label: &str) -> bool {
    let (statement_start, statement_end) = statement_bounds(body, start);
    let statement = &body[statement_start..statement_end];
    // Full HTML sanitizers suppress the lead for any sink; contextual
    // HTML encoders only for HTML sinks (an encoded value reaching
    // `eval` or a navigation sink is still a lead).
    if statement.contains("DOMPurify.sanitize(")
        || statement.contains("sanitizeHtml(")
        || statement.contains("filterXSS(")
    {
        return true;
    }
    let html_sink = label.contains("innerHTML")
        || label.contains("outerHTML")
        || label.contains("srcdoc")
        || label.contains("setHTMLUnsafe")
        || label.contains("document.write")
        || label.contains("insertAdjacentHTML")
        || label.contains("jQuery")
        || label.contains("dangerouslySetInnerHTML");
    html_sink
        && (entity_encoding_chain_wraps_sink(statement)
            || statement.contains("encodeURIComponent(")
            || statement.contains("escapeHtml(")
            || statement.contains("escapeHTML(")
            || statement.contains("_.escape(")
            || statement.contains("he.encode("))
}

/// The byte range of the statement containing byte offset `pos`: back to the
/// nearest unquoted `;`/`\n` (or the start of `body`), forward to the next
/// one (or the end). Quote-aware (single, double, backtick, with `\`
/// escaping) in a single left-to-right scan, because a naive quote-blind
/// scan mistakes the literal `;` inside an HTML entity like `&amp;` for a
/// statement separator and truncates the statement mid-string.
fn statement_bounds(body: &str, pos: usize) -> (usize, usize) {
    let bytes = body.as_bytes();
    let is_boundary = |c: u8| c == b';' || c == b'\n';
    let is_quote = |c: u8| c == b'\'' || c == b'"' || c == b'`';
    let mut quote: Option<u8> = None;
    let mut start_bound = 0usize;
    let mut i = 0usize;
    while i < pos.min(bytes.len()) {
        let c = bytes[i];
        match quote {
            Some(q) => {
                if c == b'\\' {
                    i += 2;
                    continue;
                }
                if c == q {
                    quote = None;
                }
            }
            None => {
                if is_boundary(c) {
                    start_bound = i + 1;
                } else if is_quote(c) {
                    quote = Some(c);
                }
            }
        }
        i += 1;
    }
    let mut end_bound = bytes.len();
    while i < bytes.len() {
        let c = bytes[i];
        match quote {
            Some(q) => {
                if c == b'\\' {
                    i += 2;
                    continue;
                }
                if c == q {
                    quote = None;
                }
            }
            None => {
                if is_boundary(c) {
                    end_bound = i;
                    break;
                } else if is_quote(c) {
                    quote = Some(c);
                }
            }
        }
        i += 1;
    }
    (start_bound, end_bound)
}

/// Textual mirror of the AST-level entity-encoding `.replace()` chain
/// recognition (`taint::REQUIRED_ESCAPED`): when the AST pass already proved
/// a statement's `<`/`>` are entity-encoded (so it recorded no trace at all),
/// this fallback must not still surface a Low "unverified source" lead for
/// the same statement -- that would contradict the AST pass's own verdict,
/// exactly like the existing `DOMPurify.sanitize(` check above.
fn entity_encoding_chain_wraps_sink(statement: &str) -> bool {
    let lower = statement.to_ascii_lowercase();
    lower.contains(".replace(") && lower.contains("&lt;") && lower.contains("&gt;")
}

/// Traced `source -> sink` flows and the byte-range spans they cover.
/// Traced flows as `(value, confidence, calibrated score)`.
type TaintResult = (Vec<(String, Confidence, u8)>, Vec<(usize, usize)>);

/// Run the AST taint pass over the shared parse, returning traced flows
/// and their covering spans. `None` (unparseable in every grammar) yields
/// empty, and the regex fallback below still runs.
fn run_taint(ast: Option<&swc_core::ecma::ast::Module>) -> TaintResult {
    match ast {
        Some(module) => modules::analyze_standalone(module),
        None => (Vec::new(), Vec::new()),
    }
}

/// Push a finding iff its value has not been seen, keeping dedup on `value`.
#[allow(clippy::too_many_arguments)]
fn push_unique(
    findings: &mut Vec<Finding>,
    seen: &mut BTreeSet<String>,
    session: SessionId,
    url: Option<&str>,
    value: String,
    confidence: Confidence,
    score: Option<u8>,
    source: Source,
) {
    if seen.insert(value.clone()) {
        let finding = Finding::new(
            session,
            FindingKind::Config,
            None,
            value,
            confidence,
            Provenance::new(source, url.map(str::to_owned)),
        );
        findings.push(match score {
            Some(score) => finding.with_confidence_score(score),
            None => finding,
        });
    }
}

impl Extractor for DomSinkExtractor {
    fn name(&self) -> &'static str {
        "dom-sinks"
    }

    fn priority(&self) -> u8 {
        42
    }

    fn applies_to(&self, input: &ExtractInput) -> bool {
        input.kind == ContentKind::JavaScript
    }

    fn wants_js_ast(&self) -> bool {
        true
    }

    fn extract(&self, input: &ExtractInput) -> Vec<Finding> {
        // Direct call: parse here (the registry path shares one parse).
        // The prefilter still gates the parse itself on this path, and
        // its verdict is passed through so it is not scanned twice.
        let gate = should_run_taint_ast(&input.body, &self.message, &self.navigation_sink_hint);
        let parsed = if gate {
            crate::js_parse::parse_js(&input.body, input.url.as_deref())
        } else {
            None
        };
        self.extract_gated(input, parsed.as_ref().map(|p| &p.module), gate)
    }

    fn extract_with_js_ast(
        &self,
        input: &ExtractInput,
        ast: Option<&swc_core::ecma::ast::Module>,
    ) -> Vec<Finding> {
        let gate = should_run_taint_ast(&input.body, &self.message, &self.navigation_sink_hint);
        self.extract_gated(input, ast, gate)
    }

    fn wants_batch(&self) -> bool {
        true
    }

    fn retain_batch_input(&self, retained: &mut Vec<ExtractInput>, input: ExtractInput) {
        Self::retain_module_input(retained, input);
    }

    fn extract_batch(&self, inputs: &[ExtractInput]) -> Vec<Finding> {
        Self::extract_modules(inputs)
    }
}

impl DomSinkExtractor {
    fn extract_gated(
        &self,
        input: &ExtractInput,
        ast: Option<&swc_core::ecma::ast::Module>,
        taint_gate: bool,
    ) -> Vec<Finding> {
        let body = &input.body;
        let session = input.session_id;
        let url = input.url.as_deref();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut findings = Vec::new();

        // Pass 1: static taint flows (AST).
        let (traces, traced_spans) = if taint_gate {
            run_taint(ast)
        } else {
            (Vec::new(), Vec::new())
        };
        for (value, confidence, score) in traces {
            push_unique(
                &mut findings,
                &mut seen,
                session,
                url,
                value,
                confidence,
                Some(score),
                Source::JsAst,
            );
        }

        // Pass 2: regex fallback. Sink leads whose statement was already traced
        // are suppressed; everything else is a Low "unverified source" lead.
        for (regex, label) in &self.sink_patterns {
            for m in regex.find_iter(body) {
                let start = m.start();
                if traced_spans
                    .iter()
                    .any(|&(lo, hi)| lo <= start && start < hi)
                {
                    continue;
                }
                if sanitizer_wraps_sink(body, start, label) {
                    continue;
                }
                push_unique(
                    &mut findings,
                    &mut seen,
                    session,
                    url,
                    format!(
                        "dom sink (unverified source): {label}: {}",
                        snippet(body, start)
                    ),
                    Confidence::Low,
                    // Unverified source lead (TECH-11 factors:
                    // unknown tier, partial/ambiguous unknown).
                    Some(20),
                    Source::JsRegex,
                );
            }
        }

        // WebAssembly references (reported as-is).
        for (regex, label) in &self.wasm_patterns {
            for m in regex.find_iter(body) {
                push_unique(
                    &mut findings,
                    &mut seen,
                    session,
                    url,
                    format!("{label}: {}", snippet(body, m.start())),
                    Confidence::Low,
                    None,
                    Source::JsRegex,
                );
            }
        }

        // postMessage receivers: a missing or weak origin check in the
        // handler body is the interesting case, so it is bumped to Medium.
        for regex in &self.message {
            for m in regex.find_iter(body) {
                let window = handler_window(body, m.start());
                let (label, confidence) = match classify_origin_check(window) {
                    OriginCheck::Strong => ("postMessage receiver", Confidence::Low),
                    OriginCheck::Weak => (
                        "postMessage receiver (weak origin check)",
                        Confidence::Medium,
                    ),
                    OriginCheck::None => (
                        "postMessage receiver (no origin check nearby)",
                        Confidence::Medium,
                    ),
                };
                push_unique(
                    &mut findings,
                    &mut seen,
                    session,
                    url,
                    format!("{label}: {}", snippet(body, m.start())),
                    confidence,
                    None,
                    Source::JsRegex,
                );
            }
        }

        findings
    }
}

#[cfg(test)]
mod tests {
    include!("domsinks_tests.rs");
}
