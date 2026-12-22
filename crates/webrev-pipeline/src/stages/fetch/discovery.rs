//! Resolve and enqueue in-scope resources; classify fetched content.
use super::scheduler::{Candidate, Frontier, ResourceHint};
use regex::Regex;
use std::{collections::BTreeSet, path::Path};
use webrev_core::Scope;
use webrev_extract::ContentKind;

pub(super) fn detect_kind(url: &str, content_type: &str) -> ContentKind {
    let ct = content_type.to_ascii_lowercase();
    // Strip any query/fragment before inspecting the file extension.
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default();
    let is_js_ext = ext.eq_ignore_ascii_case("js") || ext.eq_ignore_ascii_case("mjs");
    let is_json_ext = ext.eq_ignore_ascii_case("json") || ext.eq_ignore_ascii_case("webmanifest");
    let is_wasm_ext = ext.eq_ignore_ascii_case("wasm");
    if ct.contains("application/wasm") || is_wasm_ext {
        ContentKind::Wasm
    } else if ct.contains("javascript") || ct.contains("ecmascript") || is_js_ext {
        ContentKind::JavaScript
    } else if ct.contains("json") || is_json_ext {
        ContentKind::Json
    } else {
        ContentKind::Html
    }
}

/// Resolve `href` against `base` with the WHATWG URL parser (the same
/// parsing the fetcher and Chromium apply), returning the canonical
/// serialization. Hand-rolled resolution disagreed with WHATWG on
/// backslashes, userinfo and numeric-IP spellings, which is exactly how an
/// out-of-scope host gets smuggled past the scope gate. Non-HTTP(S) and
/// credential-bearing results are refused.
pub(super) fn resolve_url(base: &str, href: &str) -> Option<String> {
    let href = href.trim();
    if href.is_empty() || href.starts_with('#') {
        return None;
    }
    let base = Scope::canonical_url(base)?;
    let joined = base.join(href).ok()?;
    let mut canonical = Scope::canonical_url(joined.as_str())?;
    if !matches!(canonical.scheme(), "http" | "https") {
        return None;
    }
    canonical.set_fragment(None);
    Some(canonical.to_string())
}

/// Discovery bounds per regex per body: a hostile page must not make
/// the fetch stage allocate an unbounded href list before the
/// frontier bound ever sees it.
pub(super) const MAX_DISCOVERED_PER_PATTERN: usize = 4096;
const MAX_DISCOVERED_HREF_BYTES: usize = 8192;

/// Collect the first capture group of every match (used for `<script src>` and
/// `<a href>` discovery), bounded; returns the dropped count so the
/// caller can report truncation instead of silently losing coverage.
pub(super) fn capture_group1_capped(re: &Regex, html: &str) -> (Vec<String>, usize) {
    let mut out = Vec::new();
    let mut dropped = 0usize;
    for captures in re.captures_iter(html) {
        let Some(m) = captures.get(1) else { continue };
        if out.len() >= MAX_DISCOVERED_PER_PATTERN || m.as_str().len() > MAX_DISCOVERED_HREF_BYTES {
            dropped += 1;
            continue;
        }
        out.push(m.as_str().to_owned());
    }
    (out, dropped)
}

#[cfg(test)]
pub(super) fn capture_group1(re: &Regex, html: &str) -> Vec<String> {
    capture_group1_capped(re, html).0
}

/// Canonical serialization without `#fragment`, so the same page is not
/// re-queued under two spellings. Unparseable input is returned fragmentless
/// and left for the scope gate to refuse.
pub(super) fn strip_fragment(url: &str) -> String {
    canonical_visited_key(url)
}

/// Canonical key for the visited set (TECH-8): two spellings of one
/// resource must cost one request. Normalisation is exactly what the
/// WHATWG parser already guarantees — scheme/host case folded, default
/// port dropped, dot segments resolved — plus fragment removal (a
/// fragment is never sent to the server) and empty path → `/`.
/// Deliberately *not* normalised: the query string (tracking
/// parameters included — `?utm_source=x` can select different content
/// and there is no proof otherwise), a non-root trailing slash
/// (`/app` and `/app/` are distinct resources on many servers), and
/// percent-encoding spellings. Unparseable input falls back to the
/// fragmentless string and is left for the scope gate to refuse.
pub(super) fn canonical_visited_key(url: &str) -> String {
    if let Ok(mut parsed) = reqwest::Url::parse(url) {
        parsed.set_fragment(None);
        if parsed.path().is_empty() {
            parsed.set_path("/");
        }
        return parsed.to_string();
    }
    url.split('#').next().unwrap_or(url).to_owned()
}

/// Well-known files fetched per seed origin when the operator opts in
/// (`OpsecConfig::known_files`, `--known-files`). Bounded by
/// construction: this fixed list, once per distinct seed origin,
/// inside the ordinary scope/budget rules.
pub(super) const KNOWN_FILES: &[&str] = &[
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
    "/manifest.json",
];

/// Cap on JS asset references taken from one file: a bundle manifest
/// can name thousands of chunks, and the frontier/budget bounds are
/// the backstop, not the first line.
const MAX_JS_ASSETS_PER_FILE: usize = 256;

/// JS asset references a script makes to other scripts (TECH-8):
/// dynamic `import("…")`, static `import … from "…"` /
/// `export … from "…"`, `require("…")`, and bare string literals that
/// look like chunk paths (`"static/chunks/123-abc.js"`, the shape
/// webpack/Next/Vite manifests embed). Only `.js`/`.mjs`/`.cjs`
/// targets (optional query) that are path-like (contain `/` or start
/// with `.`) are taken, so a stray `"foo.js"` label in prose is not
/// fetched; resolution, scope and the asset-depth bound are applied
/// by the caller exactly as for `<script src>`. Order-preserving,
/// deduplicated, capped.
pub(super) fn discover_js_assets(body: &str) -> Vec<String> {
    use std::sync::OnceLock;
    static ASSET_RE: OnceLock<Regex> = OnceLock::new();
    let re = ASSET_RE.get_or_init(|| {
        Regex::new(r#"["'`]([^"'`\s]{1,512}?\.(?:js|mjs|cjs)(?:\?[^"'`\s]*)?)["'`]"#)
            .expect("constant js-asset pattern must compile")
    });
    let mut seen = BTreeSet::new();
    let mut assets = Vec::new();
    for captures in re.captures_iter(body) {
        let Some(candidate) = captures.get(1).map(|m| m.as_str()) else {
            continue;
        };
        let path_like = candidate.contains('/')
            || candidate.starts_with('.')
            || candidate.starts_with("http://")
            || candidate.starts_with("https://");
        // Template placeholders and sourcemaps are not fetchable chunks.
        if !path_like || candidate.contains("${") || candidate.contains('*') {
            continue;
        }
        if seen.insert(candidate.to_owned()) {
            assets.push(candidate.to_owned());
            if assets.len() >= MAX_JS_ASSETS_PER_FILE {
                break;
            }
        }
    }
    assets
}

/// Resolve, normalize, scope-filter, and enqueue a batch of hrefs at `depth`.
///
/// `seq` is a monotonically increasing discovery counter the caller owns
/// across the whole crawl; it only affects `BestFirst` tie-breaking (oldest
/// discovery wins) and is ignored by `Bfs`.
#[allow(clippy::too_many_arguments)]
pub(super) fn enqueue(
    frontier: &mut Frontier,
    seq: &mut u64,
    visited: &BTreeSet<String>,
    scope: &Scope,
    base: &str,
    hrefs: &[String],
    depth: usize,
    asset_depth: usize,
    hint: ResourceHint,
) {
    for href in hrefs {
        let Some(abs) = resolve_url(base, href).map(|u| canonical_visited_key(&u)) else {
            continue;
        };
        if scope.allows(&abs) && !visited.contains(&abs) {
            // A GET to /logout, /delete?id=.. or ?action=unsubscribe can change
            // state. Never crawl such links; they are logged, not fetched.
            if let Some(word) = crate::active::destructive_keyword(&abs) {
                tracing::info!(url = %webrev_core::redact_url(&abs), keyword = word, "crawl link refused: looks state-changing");
                continue;
            }
            if frontier.push(
                Candidate {
                    url: abs,
                    depth,
                    asset_depth,
                },
                hint,
                *seq,
            ) {
                *seq += 1;
            }
        }
    }
}

#[cfg(test)]
mod destructive_link_tests {
    use super::*;
    use webrev_core::CrawlerStrategy;

    #[test]
    fn discovery_capture_is_capped_and_drops_are_counted() {
        let re = Regex::new(r#"href="([^"]+)""#).unwrap();
        let html = (0..MAX_DISCOVERED_PER_PATTERN + 10).fold(String::new(), |mut acc, i| {
            use std::fmt::Write as _;
            let _ = write!(acc, r#"<a href="/p{i}">x</a>"#);
            acc
        });
        let (found, dropped) = capture_group1_capped(&re, &html);
        assert_eq!(found.len(), MAX_DISCOVERED_PER_PATTERN);
        assert_eq!(dropped, 10);
        let huge = format!(r#"<a href="/{}">x</a>"#, "a".repeat(9000));
        let (found, dropped) = capture_group1_capped(&re, &huge);
        assert_eq!(found, [] as [std::string::String; 0]);
        assert_eq!(dropped, 1);
    }

    #[test]
    fn crawler_never_enqueues_state_changing_links() {
        let scope = Scope::new(vec!["ex.com".into()], vec![]);
        let mut frontier = Frontier::new(CrawlerStrategy::Bfs);
        let mut seq = 0u64;
        let hrefs = vec![
            "/logout".to_owned(),
            "/items?action=delete&id=2".to_owned(),
            "/unsubscribe".to_owned(),
            "/static/remove.js".to_owned(),
            "/about".to_owned(),
        ];
        enqueue(
            &mut frontier,
            &mut seq,
            &BTreeSet::new(),
            &scope,
            "https://ex.com/",
            &hrefs,
            1,
            0,
            ResourceHint::Link,
        );
        let mut urls = Vec::new();
        while let Some(c) = frontier.pop() {
            urls.push(c.url);
        }
        assert_eq!(
            urls,
            ["https://ex.com/static/remove.js", "https://ex.com/about"]
        );
    }

    /// TECH-8: spellings of one resource share a visited key; distinct
    /// resources (query, trailing slash) do not.
    #[test]
    fn canonical_visited_key_folds_spelling_not_identity() {
        assert_eq!(
            canonical_visited_key("HTTPS://EX.COM:443/a/../b.js#frag"),
            "https://ex.com/b.js"
        );
        assert_eq!(
            canonical_visited_key("http://ex.com:80"),
            canonical_visited_key("http://ex.com/")
        );
        assert_ne!(
            canonical_visited_key("https://ex.com/a?utm_source=x"),
            canonical_visited_key("https://ex.com/a"),
            "tracking parameters are not stripped without proof"
        );
        assert_ne!(
            canonical_visited_key("https://ex.com/app"),
            canonical_visited_key("https://ex.com/app/"),
            "non-root trailing slash stays distinct"
        );
        assert_ne!(
            canonical_visited_key("https://ex.com:8443/a"),
            canonical_visited_key("https://ex.com/a"),
            "non-default port stays distinct"
        );
    }

    /// TECH-8: chunk references in JS are discovered; labels, templates
    /// and sourcemaps are not.
    #[test]
    fn discover_js_assets_finds_chunks_not_labels() {
        let body = r#"
            const a = () => import("./lazy-1.js");
            import x from "/static/vendor.mjs?v=3";
            const m = {"123":"static/chunks/123-abc.js","124":"static/chunks/124-def.js"};
            require("../lib/util.cjs");
            const label = "foo.js";
            const tpl = `./chunks/${id}.js`;
            //# sourceMappingURL=main.js.map
            import("./lazy-1.js");
        "#;
        assert_eq!(
            discover_js_assets(body),
            [
                "./lazy-1.js",
                "/static/vendor.mjs?v=3",
                "static/chunks/123-abc.js",
                "static/chunks/124-def.js",
                "../lib/util.cjs",
            ]
        );
        assert_eq!(
            discover_js_assets("const x = 1;"),
            [] as [std::string::String; 0]
        );
    }
}
