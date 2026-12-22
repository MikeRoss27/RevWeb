//! Extracts HTTP header names the target code reads or sets, so the
//! opt-in header-mining check can test the names this target actually
//! honours before falling back to the generic curated core.
//!
//! Patterns are deliberately narrow (a `headers` receiver or a
//! `getHeader`/`setHeader` call, or a quoted `X-…` key inside a
//! `headers: { … }` object) so ordinary strings do not become mining
//! candidates. Names are validated as HTTP tokens and capped per file.

use crate::traits::{ContentKind, ExtractInput, Extractor};
use regex::Regex;
use std::collections::BTreeSet;
use webrev_core::{Confidence, Finding, FindingKind, Provenance, Source};

/// Per-file candidate cap: a bundle naming hundreds of headers is a
/// header library, not a target-specific signal.
const MAX_HEADER_NAMES: usize = 256;

/// Header-name extractor.
pub struct HeaderNameExtractor {
    read: Regex,
    object_block: Regex,
    object_key: Regex,
}

impl HeaderNameExtractor {
    /// # Panics
    ///
    /// Never at runtime: all patterns are constants verified by tests.
    #[must_use]
    pub fn new() -> Self {
        let compile = |p: &str| Regex::new(p).expect("constant header pattern must compile");
        Self {
            // headers.get('X-…'), headers['X-…'], req.headers["x-…"],
            // getHeader('X-…'), setHeader('X-…', …)
            read: compile(
                r#"(?:\bheaders\s*(?:\.\s*get\s*\(|\[)|\b(?:get|set)Header\s*\()\s*["'`]([A-Za-z][A-Za-z0-9-]{0,63})["'`]"#,
            ),
            // headers: { 'X-…': …, "X-…": … } — quoted X- keys only,
            // the shape fetch/axios callers use for custom headers.
            object_block: compile(r"(?s)\bheaders\s*:\s*\{([^}]{0,2000})\}"),
            object_key: compile(r#"["'`]([Xx]-[A-Za-z0-9-]{1,62})["'`]\s*:"#),
        }
    }
}

impl Default for HeaderNameExtractor {
    fn default() -> Self {
        Self::new()
    }
}

/// A plausible header name: HTTP token characters, no trailing dash,
/// at least two characters. Single-word names (`authorization`) are
/// kept; the mining check filters standard/dangerous names itself.
fn plausible(name: &str) -> bool {
    // Response-header names read/set by client code are noise for
    // request-header mining and would fill the candidate cap.
    const RESPONSE_ONLY: &[&str] = &[
        "content-type",
        "content-length",
        "set-cookie",
        "cache-control",
        "x-frame-options",
        "x-content-type-options",
        "content-security-policy",
        "strict-transport-security",
        "access-control-allow-origin",
        "access-control-allow-headers",
        "access-control-allow-methods",
        "access-control-allow-credentials",
        "access-control-expose-headers",
        "access-control-max-age",
        "etag",
        "last-modified",
        "expires",
        "location",
        "server",
        "date",
        "vary",
        "www-authenticate",
        "retry-after",
        "content-encoding",
        "content-disposition",
        "x-powered-by",
        "x-request-id",
    ];
    !RESPONSE_ONLY.contains(&name.to_ascii_lowercase().as_str())
        && name.len() >= 2
        && !name.ends_with('-')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

impl Extractor for HeaderNameExtractor {
    fn name(&self) -> &'static str {
        "header-names"
    }

    fn priority(&self) -> u8 {
        47
    }

    fn applies_to(&self, input: &ExtractInput) -> bool {
        matches!(input.kind, ContentKind::Html | ContentKind::JavaScript)
    }

    fn extract(&self, input: &ExtractInput) -> Vec<Finding> {
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut names: Vec<String> = Vec::new();
        let mut push = |name: &str, names: &mut Vec<String>| {
            if names.len() < MAX_HEADER_NAMES
                && plausible(name)
                && seen.insert(name.to_ascii_lowercase())
            {
                names.push(name.to_owned());
            }
        };
        for cap in self.read.captures_iter(&input.body) {
            push(&cap[1], &mut names);
        }
        for block in self.object_block.captures_iter(&input.body) {
            for cap in self.object_key.captures_iter(&block[1]) {
                push(&cap[1], &mut names);
            }
        }
        names
            .into_iter()
            .map(|name| {
                Finding::new(
                    input.session_id,
                    FindingKind::HeaderName,
                    None,
                    name,
                    Confidence::Low,
                    Provenance::new(Source::JsRegex, input.url.clone()),
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use webrev_core::SessionId;

    fn names(body: &str) -> Vec<String> {
        let input = ExtractInput {
            session_id: SessionId::new(),
            url: Some("https://app.example.com/app.js".into()),
            kind: ContentKind::JavaScript,
            body: body.to_owned(),
            headers: Vec::new(),
            bytes: None,
        };
        HeaderNameExtractor::new()
            .extract(&input)
            .into_iter()
            .map(|f| f.value)
            .collect()
    }

    #[test]
    fn extracts_read_and_set_header_names() {
        // X-Frame-Options / Content-Type are response headers: filtered.
        let found = names(
            "const id = req.headers['x-internal-user-id']; \
             const dbg = headers.get(\"X-Debug\"); \
             res.setHeader('X-Frame-Options', 'DENY'); \
             fetch(u, { headers: { 'X-Tenant-Id': t, 'Content-Type': 'application/json' } });",
        );
        assert_eq!(found, ["x-internal-user-id", "X-Debug", "X-Tenant-Id"]);
    }

    #[test]
    fn ignores_plain_strings_and_dedupes_case_insensitively() {
        let found = names(
            "const label = 'X-Not-A-Header'; headers.get('X-Debug'); headers.get('x-debug');",
        );
        assert_eq!(found, ["X-Debug"]);
    }
}
