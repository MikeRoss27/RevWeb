// crates/webrev-extract/src/extractors/metadata/params.rs
//! Extracts a parameter wordlist: names the target code *reads*
//! (`URLSearchParams`/`searchParams.get|has`, `location.search`
//! parsing, `req.query`/`req.body` access and destructuring,
//! `formData.get`), URL query names, HTML form field names, and
//! JSON/object body keys it sends. Read names come first: they are
//! the opt-in param-mining candidates tested before any generic
//! list (see `docs/wordlists.md`). Patterns stay narrow (a named
//! receiver, never a bare `.get(…)`) so ordinary strings and `Map`
//! lookups do not become candidates. Names are validated, deduped
//! case-sensitively (parameter names are), and capped per file.
//! `FindingKind::Parameter` already carries exactly this meaning at
//! `Info` severity, so no new kind was added for tranche 2.

use crate::traits::{ContentKind, ExtractInput, Extractor};
use regex::Regex;
use std::collections::BTreeSet;
use webrev_core::{Confidence, Finding, FindingKind, Provenance, Source};

/// Per-file candidate cap: a bundle naming hundreds of parameters
/// is a framework, not a target-specific signal.
const MAX_PARAM_NAMES: usize = 256;

/// Parameter-name extractor.
pub struct ParamExtractor {
    read: Regex,
    destructure: Regex,
    query: Regex,
    network_url: Regex,
    html_url: Regex,
    body_object: Regex,
    form_field: Regex,
    json_key: Regex,
}

impl ParamExtractor {
    /// # Panics
    ///
    /// Never at runtime: all patterns are constants verified by `patterns_compile`.
    #[must_use]
    pub fn new() -> Self {
        let compile = |p: &str| Regex::new(p).expect("constant param pattern must compile");
        Self {
            // Names the code reads: searchParams.get('debug'),
            // useSearchParams().has('preview'),
            // new URLSearchParams(location.search).get('trace'),
            // params.get('page'), formData.get('email'),
            // req.query.debug, req.body['isAdmin'].
            read: compile(
                r#"(?:\b(?:useSearchParams|searchParams|urlSearchParams|queryParams|params|formData)\s*(?:\(\s*\))?|\bURLSearchParams\s*\([^)]{0,200}\))\s*\.\s*(?:get|has|getAll)\s*\(\s*["'`]([A-Za-z_][A-Za-z0-9_\-.\[\]]{0,63})["'`]|\b(?:req|request)\s*\.\s*(?:query|body)\s*(?:\.\s*([A-Za-z_$][A-Za-z0-9_$]{0,63})|\[\s*["'`]([A-Za-z_][A-Za-z0-9_\-.\[\]]{0,63})["'`]\s*\])"#,
            ),
            // const { debug, tenant: t } = req.query;
            // const { isAdmin } = await request.json();
            // const { preview } = await searchParams;
            destructure: compile(
                r"\{([^{}]{1,400})\}\s*=\s*(?:await\s+)?(?:(?:req|request)\s*\.\s*(?:query|body)\b|(?:req|request)\s*\.\s*json\s*\(\s*\)|searchParams\b)",
            ),
            // `?a=1&b[0]=2` → a, b[0]
            query: compile(r"[?&]([A-Za-z_][A-Za-z0-9_\-\[\].]{0,60})="),
            // This unanchored search needs only the `http` suffix; matching
            // optional receiver identifiers adds a Unicode DFA but no captures.
            network_url: compile(
                r#"(?:fetch|axios\.(?:get|post|put|patch|delete)|http\.(?:get|post|put|patch|delete))\s*\(\s*["'`]([^"'`]+)["'`]"#,
            ),
            html_url: compile(r#"(?i)\b(?:href|action)\s*=\s*["']([^"']+)["']"#),
            body_object: compile(
                r"(?s)(?:JSON\.stringify\s*\(|axios\.(?:post|put|patch)\s*\([^,]+,)\s*\{([^}]+)\}",
            ),
            // `<input name="email">`, also select/textarea.
            form_field: compile(
                r#"(?i)<(?:input|select|textarea)\b[^>]*\bname\s*=\s*["']([^"']+)["']"#,
            ),
            // Quoted object/JSON keys: `"userId":` (quoted only, to stay
            // precise). Requires the quote to be preceded by `{`/`,`/start
            // of input (an object-literal key position) rather than bare on
            // `"...":`, so a JS ternary (`cond ? "yes" : "no"`) — whose
            // branches are *also* `"quoted string" :`-shaped — doesn't get
            // its branch values reported as bogus parameter names.
            json_key: compile(r#"(?:^|[{,])\s*["']([A-Za-z_$][A-Za-z0-9_$\-.]{1,60})["']\s*:"#),
        }
    }

    fn push(name: &str, seen: &mut BTreeSet<String>, out: &mut Vec<String>) {
        if out.len() < MAX_PARAM_NAMES && plausible(name) && seen.insert(name.to_owned()) {
            out.push(name.to_owned());
        }
    }

    fn collect(re: &Regex, body: &str, seen: &mut BTreeSet<String>, out: &mut Vec<String>) {
        for cap in re.captures_iter(body) {
            // First participating group: the read pattern has one
            // alternative per shape.
            if let Some(name) = cap.iter().skip(1).flatten().next() {
                Self::push(name.as_str(), seen, out);
            }
        }
    }

    fn collect_destructured(&self, body: &str, seen: &mut BTreeSet<String>, out: &mut Vec<String>) {
        for cap in self.destructure.captures_iter(body) {
            for part in cap[1].split(',') {
                // `debug`, `tenant: t`, `'x-custom': x`, `page = 1`;
                // `...rest` and computed keys are not names.
                let key = part.split([':', '=']).next().unwrap_or("").trim();
                let key = key.trim_matches(['"', '\'', '`']);
                Self::push(key, seen, out);
            }
        }
    }
}

/// A plausible parameter name: token-shaped, at most 64 bytes, no
/// `..`, no trailing separator. Credential/destructive-shaped
/// names are kept here (extraction is observation); the mining
/// check refuses to send them.
fn plausible(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'$')
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'[' | b']' | b'$')
        })
        && !name.contains("..")
        && !name.ends_with(['-', '.', '['])
}

impl Default for ParamExtractor {
    fn default() -> Self {
        Self::new()
    }
}

impl Extractor for ParamExtractor {
    fn name(&self) -> &'static str {
        "params"
    }

    fn priority(&self) -> u8 {
        48
    }

    fn applies_to(&self, input: &ExtractInput) -> bool {
        matches!(input.kind, ContentKind::Html | ContentKind::JavaScript)
    }

    fn extract(&self, input: &ExtractInput) -> Vec<Finding> {
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut names: Vec<String> = Vec::new();

        // Read names first, so the per-file cap cannot evict the
        // names this target actually honours in favour of names it
        // merely sends.
        Self::collect(&self.read, &input.body, &mut seen, &mut names);
        self.collect_destructured(&input.body, &mut seen, &mut names);
        if let Some(url) = &input.url {
            Self::collect(&self.query, url, &mut seen, &mut names);
        }
        for cap in self.network_url.captures_iter(&input.body) {
            Self::collect(&self.query, &cap[1], &mut seen, &mut names);
        }
        for cap in self.body_object.captures_iter(&input.body) {
            Self::collect(
                &self.json_key,
                &format!("{{{}}}", &cap[1]),
                &mut seen,
                &mut names,
            );
        }
        if input.kind == ContentKind::Html {
            for cap in self.html_url.captures_iter(&input.body) {
                Self::collect(&self.query, &cap[1], &mut seen, &mut names);
            }
            Self::collect(&self.form_field, &input.body, &mut seen, &mut names);
        }

        names
            .into_iter()
            .map(|name| {
                Finding::new(
                    input.session_id,
                    FindingKind::Parameter,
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

    #[test]
    fn patterns_compile() {
        let _ = ParamExtractor::new();
    }

    #[test]
    fn extracts_query_json_and_form_names() {
        let html = r#"
            <form><input name="email"><input name="csrf_token"></form>
            <script>
              fetch("/api/search?q=1&page=2");
              fetch('/api/users', {body: JSON.stringify({ "userId": 1, "isAdmin": false })});
            </script>"#;
        let input = ExtractInput::new(SessionId::new(), None, ContentKind::Html, html);
        let names: Vec<String> = ParamExtractor::new()
            .extract(&input)
            .into_iter()
            .map(|f| f.value)
            .collect();
        for expected in ["email", "csrf_token", "q", "page", "userId", "isAdmin"] {
            assert!(
                names.contains(&expected.to_owned()),
                "missing {expected}: {names:?}"
            );
        }
        // Deduplicated.
        let mut sorted = names.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), names.len());
    }

    #[test]
    fn ternary_branches_are_not_reported_as_parameters() {
        let js = r#"const label = cond ? "yes" : "no"; const o = {"realKey": 1};"#;
        let input = ExtractInput::new(SessionId::new(), None, ContentKind::JavaScript, js);
        let names: Vec<String> = ParamExtractor::new()
            .extract(&input)
            .into_iter()
            .map(|f| f.value)
            .collect();
        assert!(!names.contains(&"yes".to_owned()), "got: {names:?}");
        assert!(!names.contains(&"no".to_owned()), "got: {names:?}");
        assert!(!names.contains(&"realKey".to_owned()), "got: {names:?}");
    }

    #[test]
    fn internal_object_keys_and_example_query_strings_are_not_http_parameters() {
        let js = r#"const settings = {"internalFlag": true}; const example = "?debug=1"; fetch('/api?q=ok');"#;
        let input = ExtractInput::new(SessionId::new(), None, ContentKind::JavaScript, js);
        let names: Vec<_> = ParamExtractor::new()
            .extract(&input)
            .into_iter()
            .map(|f| f.value)
            .collect();
        assert_eq!(names, ["q"]);
    }

    #[test]
    fn httpclient_receiver_prefix_preserves_parameter_url_captures() {
        let extractor = ParamExtractor::new();
        let legacy = Regex::new(
            r#"(?:fetch|axios\.(?:get|post|put|patch|delete)|(?:[A-Za-z_$][\w$]*\.)*http\.(?:get|post|put|patch|delete))\s*\(\s*["'`]([^"'`]+)["'`]"#,
        )
        .unwrap();
        for receiver in [
            "http",
            "this.http",
            "client_é.http",
            "é.http",
            "a.b.http",
            "myhttp",
            "http2",
            "cache",
            "axios",
        ] {
            for method in ["get", "post", "put", "delete", "patch", "GET", "head"] {
                for quote in ['\'', '"', '`'] {
                    let body = format!(
                        "{receiver}.{method}({quote}/records?q=1{quote}); fetch('/next?page=1');"
                    );
                    let captures = |regex: &Regex| {
                        regex
                            .captures_iter(&body)
                            .map(|capture| capture[1].to_owned())
                            .collect::<Vec<_>>()
                    };
                    assert_eq!(
                        captures(&extractor.network_url),
                        captures(&legacy),
                        "{body}"
                    );
                }
            }
        }
    }

    #[test]
    fn extracts_query_parameters_from_angular_httpclient_template_urls() {
        let js = r"return this.http.get(`${this.hostServer}/rest/products/search?q=${criteria}`)";
        let input = ExtractInput::new(SessionId::new(), None, ContentKind::JavaScript, js);
        let names: Vec<_> = ParamExtractor::new()
            .extract(&input)
            .into_iter()
            .map(|finding| finding.value)
            .collect();
        assert_eq!(names, ["q"]);
    }

    fn names(body: &str) -> Vec<String> {
        let input = ExtractInput::new(SessionId::new(), None, ContentKind::JavaScript, body);
        ParamExtractor::new()
            .extract(&input)
            .into_iter()
            .map(|f| f.value)
            .collect()
    }

    #[test]
    fn extracts_names_the_code_reads() {
        let found = names(
            "const sp = new URLSearchParams(location.search); \
             if (sp.has('x')) {} \
             const a = new URLSearchParams(window.location.search).get('trace'); \
             const b = searchParams.get(\"debug\"); \
             const c = useSearchParams().get('preview'); \
             const d = params.get('page'); \
             const e = formData.get('email'); \
             const f = req.query.tenant_id; \
             const g = req.body['isAdmin']; \
             const { role, org: o } = req.query; \
             const { is_admin } = await request.json(); \
             const { beta } = await searchParams;",
        );
        // `sp.has('x')` is a renamed receiver: deliberately missed
        // rather than matching every `.has(` in the bundle.
        assert_eq!(
            found,
            [
                "trace",
                "debug",
                "preview",
                "page",
                "email",
                "tenant_id",
                "isAdmin",
                "role",
                "org",
                "is_admin",
                "beta"
            ]
        );
    }

    #[test]
    fn read_patterns_ignore_plain_strings_and_maps() {
        let found = names(
            "const label = 'debug'; const m = new Map(); m.get('debug'); \
             cache.has('preview'); const o = { debug: 1 };",
        );
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn form_fields_are_validated_and_capped() {
        let mut html = String::from("<form><input name=\"ok_name\"><input name=\"a b\">");
        for i in 0..400 {
            html.push_str("<input name=\"field");
            html.push_str(&i.to_string());
            html.push_str("\">");
        }
        html.push_str("</form>");
        let input = ExtractInput::new(SessionId::new(), None, ContentKind::Html, &html);
        let found: Vec<_> = ParamExtractor::new()
            .extract(&input)
            .into_iter()
            .map(|f| f.value)
            .collect();
        assert_eq!(found.len(), MAX_PARAM_NAMES);
        assert_eq!(found[0], "ok_name");
        assert!(!found.contains(&"a b".to_owned()));
    }
}
