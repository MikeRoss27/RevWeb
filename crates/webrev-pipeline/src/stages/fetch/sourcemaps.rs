//! Recover bounded original sources from inline or same-scope source maps.
use super::{
    discovery::{resolve_url, strip_fragment},
    request::{fetch_with_retry, FetchAuth, GetBudget},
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
/// a same-scope `.map` file. An external fetch spends one [`GetBudget`]
/// unit (acquired here, after every refusal check, so a refused map
/// costs nothing); redirect hops/retries of that fetch spend their
/// own. A resolved URL that looks state-changing under the crawl-link
/// destructive policy is refused before any request — a script naming
/// `sourceMappingURL=/account/delete` must not turn the crawler into
/// the caller of that GET. Returns `(json, refusal_message)`.
#[allow(clippy::too_many_arguments)] // a focused helper; grouping would add noise
async fn fetch_sourcemap_json(
    client: &reqwest::Client,
    base: &str,
    map_ref: &str,
    scope: &Scope,
    max_body_bytes: usize,
    auth: &FetchAuth,
    cancel: &tokio_util::sync::CancellationToken,
    budget: &GetBudget,
) -> (Option<String>, Option<String>) {
    if let Some(rest) = map_ref.strip_prefix("data:") {
        let Some((meta, data)) = rest.split_once(',') else {
            return (None, None);
        };
        let json = if meta.contains("base64") {
            base64::engine::general_purpose::STANDARD
                .decode(data)
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())
        } else {
            Some(data.to_owned())
        };
        return (json, None);
    }
    let Some(abs) = resolve_url(base, map_ref).map(|u| strip_fragment(&u)) else {
        return (None, None);
    };
    if !scope.allows(&abs) {
        return (None, None);
    }
    if let Some(word) = crate::active::destructive_keyword(&abs) {
        let message = format!(
            "sourcemap refused: state-changing URL {} (keyword {word}); coverage incomplete",
            webrev_core::redact_url(&abs)
        );
        tracing::info!(url = %webrev_core::redact_url(&abs), keyword = word, "sourcemap refused: looks state-changing");
        return (None, Some(message));
    }
    if !budget.try_acquire() {
        tracing::debug!(
            url = %webrev_core::redact_url(&abs),
            "sourcemap not fetched: GET budget exhausted"
        );
        return (None, None);
    }
    let page = fetch_with_retry(
        client,
        &abs,
        max_body_bytes,
        scope,
        auth,
        cancel,
        budget,
        true,
    )
    .await
    .ok();
    match page {
        Some(page) => (Some(page.body), page.refused_destructive_redirect),
        None => (None, None),
    }
}

/// Fetch + parse a source map and collect each recovered original source
/// as JS content, for the caller to emit in crawl sequence order. The
/// external map fetch and each recovered source spend one unit of the
/// shared literal GET budget, so sources stop exactly at `max_pages`
/// even when hops/retries already drew on it. Refusals (destructive
/// map URL, destructive redirect during the map fetch) are reported
/// as error events: partial coverage, never silently clean.
#[allow(clippy::too_many_arguments)] // a focused helper; grouping would add noise
pub(super) async fn process_sourcemap(
    client: &reqwest::Client,
    base: &str,
    map_ref: &str,
    scope: &Scope,
    budget: &GetBudget,
    events: &broadcast::Sender<PipelineEvent>,
    stage: &str,
    max_body_bytes: usize,
    auth: &FetchAuth,
    cancel: &tokio_util::sync::CancellationToken,
) -> Vec<PipelineItem> {
    let (json, refusal) = fetch_sourcemap_json(
        client,
        base,
        map_ref,
        scope,
        max_body_bytes,
        auth,
        cancel,
        budget,
    )
    .await;
    if let Some(message) = refusal {
        let _ = events.send(PipelineEvent::Error {
            stage: stage.to_owned(),
            message,
        });
    }
    let Some(json) = json else {
        return Vec::new();
    };
    let map: SourceMap = match serde_json::from_str(&json) {
        Ok(map) => map,
        Err(e) => {
            let _ = events.send(PipelineEvent::Error {
                stage: stage.to_owned(),
                message: format!("sourcemap parse ({}): {e}", webrev_core::redact_url(base)),
            });
            return Vec::new();
        }
    };

    let mut items = Vec::new();
    for (i, content) in map.sources_content.into_iter().enumerate() {
        let Some(code) = content else { continue };
        if code.trim().is_empty() {
            continue;
        }
        if !budget.try_acquire() {
            break;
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
    items
}
