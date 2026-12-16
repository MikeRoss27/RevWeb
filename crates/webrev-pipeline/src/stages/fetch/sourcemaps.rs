//! Recover bounded original sources from inline or same-scope source maps.
use super::{
    discovery::{resolve_url, strip_fragment},
    request::{fetch_with_retry, FetchAuth},
};
use crate::{PipelineEvent, PipelineItem};
use base64::Engine;
use regex::Regex;
use serde::Deserialize;
use tokio::sync::broadcast;
use webrev_core::Scope;
use webrev_extract::ContentKind;

/// The fields of a JS source map we care about for recon.
#[derive(Debug, Default, Deserialize)]
struct SourceMap {
    #[serde(default)]
    sources: Vec<String>,
    #[serde(rename = "sourcesContent", default)]
    sources_content: Vec<Option<String>>,
}

/// Last `sourceMappingURL=` reference in a file (the authoritative one).
pub(super) fn sourcemap_ref(re: &Regex, body: &str) -> Option<String> {
    re.captures_iter(body)
        .last()
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().trim().to_owned())
}

/// Resolve a `sourceMappingURL` to raw map JSON: decode a `data:` URI or fetch
/// a same-scope `.map` file.
pub(super) async fn fetch_sourcemap_json(
    client: &reqwest::Client,
    base: &str,
    map_ref: &str,
    scope: &Scope,
    max_body_bytes: usize,
    auth: &FetchAuth,
    cancel: &tokio_util::sync::CancellationToken,
) -> Option<String> {
    if let Some(rest) = map_ref.strip_prefix("data:") {
        let (meta, data) = rest.split_once(',')?;
        return if meta.contains("base64") {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(data)
                .ok()?;
            String::from_utf8(bytes).ok()
        } else {
            Some(data.to_owned())
        };
    }
    let abs = strip_fragment(&resolve_url(base, map_ref)?);
    if !scope.allows(&abs) {
        return None;
    }
    fetch_with_retry(client, &abs, max_body_bytes, scope, auth, cancel)
        .await
        .ok()
        .map(|(_, _, body, _, _)| body)
}

/// Fetch + parse a source map and collect each recovered original source
/// as JS content (bounded by `budget`), for the caller to emit in crawl
/// sequence order. Returns `(items, fetch_attempted)`: `fetch_attempted`
/// is 1 when an external `.map` request was made (a `data:` URI costs no
/// request), so the caller can charge both against the crawl budget even
/// when the map yields no sources.
#[allow(clippy::too_many_arguments)] // a focused helper; grouping would add noise
pub(super) async fn process_sourcemap(
    client: &reqwest::Client,
    base: &str,
    map_ref: &str,
    scope: &Scope,
    budget: usize,
    events: &broadcast::Sender<PipelineEvent>,
    stage: &str,
    max_body_bytes: usize,
    auth: &FetchAuth,
    cancel: &tokio_util::sync::CancellationToken,
) -> (Vec<PipelineItem>, usize) {
    if budget == 0 {
        return (Vec::new(), 0);
    }
    // An external map fetch itself consumes one budget unit; the sources it
    // yields share what remains. A `data:` URI is free to fetch.
    let fetch_attempted = usize::from(!map_ref.starts_with("data:"));
    let source_budget = budget.saturating_sub(fetch_attempted);
    let Some(json) =
        fetch_sourcemap_json(client, base, map_ref, scope, max_body_bytes, auth, cancel).await
    else {
        return (Vec::new(), fetch_attempted);
    };
    let map: SourceMap = match serde_json::from_str(&json) {
        Ok(map) => map,
        Err(e) => {
            let _ = events.send(PipelineEvent::Error {
                stage: stage.to_owned(),
                message: format!("sourcemap parse ({}): {e}", webrev_core::redact_url(base)),
            });
            return (Vec::new(), fetch_attempted);
        }
    };

    let mut items = Vec::new();
    for (i, content) in map.sources_content.into_iter().enumerate() {
        if items.len() >= source_budget {
            break;
        }
        let Some(code) = content else { continue };
        if code.trim().is_empty() {
            continue;
        }
        let name = map
            .sources
            .get(i)
            .cloned()
            .unwrap_or_else(|| format!("{base}#source{i}"));
        items.push(PipelineItem::Content {
            url: Some(name),
            kind: ContentKind::JavaScript,
            body: code,
            headers: Vec::new(),
            bytes: None,
        });
    }
    (items, fetch_attempted)
}
