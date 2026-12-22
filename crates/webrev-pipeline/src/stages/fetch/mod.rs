// crates/webrev-pipeline/src/stages/fetch/mod.rs
//! The network source stage: fetches mission seeds (and, one level deep, the
//! same-origin scripts they reference), emitting each body as `Content`.
//!
//! This is the only stage that performs network I/O. It is a *source* stage: it
//! derives work from `ctx.mission.seeds` and ignores its input channel.

#[cfg(test)]
mod comparison_tests;
mod discovery;
mod request;
mod scheduler;
mod sourcemaps;
#[cfg(test)]
mod tests;

use crate::{
    events::PipelineEvent,
    stage::{PipelineItem, Stage, StageContext},
    stages::{next_pacing_batch, pacing_delay},
};
use async_trait::async_trait;
use discovery::{
    canonical_visited_key, capture_group1_capped, detect_kind, discover_js_assets, enqueue,
    strip_fragment, KNOWN_FILES,
};
use futures::stream::{FuturesUnordered, StreamExt};
use regex::Regex;
use request::{build_client, fetch_with_retry, FetchAuth, GetBudget};
use scheduler::{Frontier, ResourceHint};
use sourcemaps::{process_sourcemap, sourcemap_ref};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::broadcast;
use webrev_core::{Result, WebrevError};
use webrev_extract::ContentKind;

/// The network source stage.
pub struct FetchStage;

impl FetchStage {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Default for FetchStage {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Stage for FetchStage {
    fn name(&self) -> &'static str {
        "fetch"
    }

    // The crawl driver (sliding-window fetch → per-result
    // discovery/enqueue/sourcemap → sequenced emission) reads best as
    // one sequential method.
    #[allow(clippy::too_many_lines)]
    async fn run(
        &self,
        ctx: StageContext,
        _input: crate::stage::ItemReceiver,
        out: crate::stage::ItemSender,
        events: broadcast::Sender<PipelineEvent>,
    ) -> Result<()> {
        let _ = events.send(PipelineEvent::StageStarted {
            stage: self.name().to_owned(),
        });

        // Fail-closed egress: refuse to send traffic directly when the policy
        // requires a proxy but none is set.
        if ctx.opsec.egress.proxy.is_none() && !ctx.opsec.egress.allow_direct {
            return Err(WebrevError::Config(
                "egress policy forbids direct connections but no proxy is configured".into(),
            ));
        }

        let client = build_client(&ctx.opsec, &ctx.mission.scope)?;
        let fetch_auth = FetchAuth::new(&ctx.opsec, &ctx.mission.seeds);
        // Constant patterns; covered by the `resolves_and_discovers` unit test.
        let script_re = Regex::new(r#"(?i)<script[^>]+src\s*=\s*["']([^"']+)["']"#)
            .expect("constant script-src pattern must compile");
        let link_re = Regex::new(r#"(?i)<a[^>]+href\s*=\s*["']([^"']+)["']"#)
            .expect("constant link pattern must compile");
        let sourcemap_re = Regex::new(r"(?im)//[#@]\s*sourceMappingURL=(\S+)")
            .expect("constant sourcemap pattern must compile");
        // Web app manifest (`<link rel="manifest" href="…">`) and service
        // worker registration (`navigator.serviceWorker.register("…")`):
        // neither is a `<script src>` or `<a href>`, so without these the
        // crawler never follows them, missing the SW's own cached-route list
        // and the manifest's `start_url`/`scope`.
        let manifest_re = Regex::new(
            r#"(?i)<link[^>]+rel\s*=\s*["']manifest["'][^>]*href\s*=\s*["']([^"']+)["']"#,
        )
        .expect("constant manifest-link pattern must compile");
        let sw_register_re =
            Regex::new(r#"(?i)serviceWorker\s*\.\s*register\s*\(\s*["']([^"']+)["']"#)
                .expect("constant service-worker pattern must compile");

        // `<link rel="modulepreload" href="…">` names a chunk the page
        // will load; it is not a `<script src>`, so follow it as one.
        let modulepreload_re = Regex::new(
            r#"(?i)<link[^>]+rel\s*=\s*["']modulepreload["'][^>]*href\s*=\s*["']([^"']+)["']"#,
        )
        .expect("constant modulepreload pattern must compile");
        // Sitemap entries (`<loc>https://…</loc>`), followed as links
        // when a sitemap is fetched (known-files opt-in or linked).
        let loc_re = Regex::new(r"(?i)<loc>\s*([^<\s]+)\s*</loc>")
            .expect("constant sitemap-loc pattern must compile");

        // Bounded breadth-first crawl. Scripts are enqueued as JS resources
        // (they never spawn further link-following); HTML links are followed up
        // to `max_depth`, and the whole crawl stops at `max_pages`.
        let max_pages = ctx.opsec.max_pages;
        let max_depth = ctx.opsec.max_depth;
        let max_body_bytes = ctx.opsec.max_body_bytes;
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut frontier = Frontier::seed(
            ctx.opsec.crawler_strategy,
            ctx.mission.seeds.iter().map(|s| strip_fragment(s)),
        );
        // Known-files opt-in (TECH-8, off by default): the fixed
        // well-known list per distinct seed origin, enqueued through
        // the same scope/destructive/budget rules as any discovery.
        // They are seeded after the mission seeds so a tight budget
        // serves the operator's targets first.
        if ctx.opsec.known_files {
            let mut origins = BTreeSet::new();
            let mut known_seq = ctx.mission.seeds.len() as u64;
            for seed in &ctx.mission.seeds {
                let Some(parsed) = webrev_core::Scope::canonical_url(seed) else {
                    continue;
                };
                let origin = parsed.origin().ascii_serialization();
                if origins.insert(origin.clone()) {
                    let hrefs: Vec<String> =
                        KNOWN_FILES.iter().map(|path| (*path).to_owned()).collect();
                    enqueue(
                        &mut frontier,
                        &mut known_seq,
                        &visited,
                        &ctx.mission.scope,
                        &format!("{origin}/"),
                        &hrefs,
                        0,
                        0,
                        ResourceHint::Script,
                    );
                }
            }
        }
        // Discovery sequence counter, shared across the whole crawl: only
        // `BestFirst` reads it (oldest-discovered-first tie-break), `Bfs`
        // ignores it entirely.
        let mut discover_seq: u64 =
            (ctx.mission.seeds.len() + KNOWN_FILES.len() * ctx.mission.seeds.len()) as u64;
        let max_concurrency = ctx.opsec.max_concurrency.max(1);
        // `processed` counts resources emitted downstream. `budget` is
        // the literal wire-GET budget (`max_pages`): every request
        // actually sent — first attempt, retry, redirect hop,
        // source-map fetch — acquires one unit before sending, and
        // each recovered source-map source acquires one too, so GETs
        // on the wire never exceed `max_pages` and emitted items stay
        // bounded by it. Failures charge the budget exactly like
        // successes: a frontier that keeps regenerating unreachable
        // URLs (pagination into a dead host, say) would otherwise
        // crawl forever without ever reaching `max_pages` successes.
        // Launches reserve their first GET up front so a launched
        // fetch is never stillborn; hops/retries draw on what remains.
        let mut processed = 0usize;
        let budget = Arc::new(GetBudget::new(max_pages));
        let mut failed = 0usize;
        let mut refused_out_of_scope = 0usize;
        let mut refused_destructive = 0usize;
        let mut first_error: Option<String> = None;
        // Consecutive rate-limited responses. Halves launch concurrency
        // per strike (up to 3x) and stretches the pacing delay, so a
        // WAF/rate limiter slows the crawl down instead of getting
        // hammered at a fixed cadence.
        let mut backoff_strikes: u32 = 0;

        // Sliding window (PERF-4): a slow URL occupies one slot, it no
        // longer freezes the whole wave. Completions are processed
        // (discovery, source maps, budget) as they land; downstream
        // emission is buffered into launch-sequence order so the report
        // order stays deterministic. Pacing keeps the old wave cadence:
        // at most `effective_concurrency` launches per sampled jitter
        // interval, so removing the wave barrier does not multiply the
        // request rate the operator configured.
        let mut in_flight = FuturesUnordered::new();
        let mut ready: BTreeMap<u64, Vec<PipelineItem>> = BTreeMap::new();
        let mut next_seq = 0u64;
        let mut emit_seq = 0u64;
        // First pacing batch: one effective-concurrency worth of
        // launches, then the sampled jitter interval applies.
        let mut batch_slots = max_concurrency;
        let mut next_batch_at = Instant::now();

        loop {
            // Cancellation stops launching; in-flight fetches drain
            // through their own bounded grace (request.rs) so successes
            // already in hand still reach the partial report.
            if ctx.cancel.is_cancelled() && in_flight.is_empty() {
                break;
            }
            // Launch while slots, budget and pacing allow.
            loop {
                if ctx.cancel.is_cancelled() {
                    break;
                }
                let effective_concurrency = (max_concurrency >> backoff_strikes.min(3)).max(1);
                if in_flight.len() >= effective_concurrency
                    || budget.remaining() == 0
                    || batch_slots == 0
                    || Instant::now() < next_batch_at
                {
                    break;
                }
                let Some(candidate) = frontier.pop() else {
                    break;
                };
                let (url, depth, asset_depth) =
                    (candidate.url, candidate.depth, candidate.asset_depth);
                if !visited.insert(canonical_visited_key(&url)) {
                    continue;
                }
                if !ctx.mission.scope.allows(&url) {
                    refused_out_of_scope += 1;
                    let _ = events.send(PipelineEvent::Error {
                        stage: self.name().to_owned(),
                        message: format!("out of scope: {}", webrev_core::redact_url(&url)),
                    });
                    continue;
                }
                // Reserve the first GET at launch, whatever the outcome
                // (BUG-2). In-flight hops/retries may have drained the
                // budget since the `remaining` check above; then this
                // candidate simply never launches (budget spent is the
                // documented stop, not a coverage error).
                if !budget.try_acquire() {
                    break;
                }
                batch_slots -= 1;
                if batch_slots == 0 {
                    let delay = pacing_delay(&ctx.opsec, backoff_strikes);
                    (batch_slots, next_batch_at) =
                        next_pacing_batch(delay, effective_concurrency, Instant::now());
                }
                let seq = next_seq;
                next_seq += 1;
                let client = client.clone();
                let auth = fetch_auth.clone();
                let scope = ctx.mission.scope.clone();
                let cancel = ctx.cancel.clone();
                let budget = Arc::clone(&budget);
                in_flight.push(async move {
                    let outcome = fetch_with_retry(
                        &client,
                        &url,
                        max_body_bytes,
                        &scope,
                        &auth,
                        &cancel,
                        &budget,
                        true,
                    )
                    .await;
                    (seq, url, depth, asset_depth, outcome)
                });
            }

            if in_flight.is_empty() {
                // Nothing running: either done, budget spent, or waiting
                // out a pacing interval with frontier work remaining.
                let pacing_wait = next_batch_at.saturating_duration_since(Instant::now());
                if budget.remaining() == 0 || pacing_wait.is_zero() || frontier.is_empty() {
                    break;
                }
                tokio::select! {
                    () = ctx.cancel.cancelled() => break,
                    () = tokio::time::sleep(pacing_wait) => continue,
                }
            }

            let pacing_wait = next_batch_at.saturating_duration_since(Instant::now());
            let (seq, url, depth, asset_depth, outcome) = tokio::select! {
                // Pacing interval elapsed while fetches run: loop back
                // to launch more without waiting for a completion.
                () = tokio::time::sleep(pacing_wait),
                    if !pacing_wait.is_zero() && !ctx.cancel.is_cancelled() => continue,
                Some(done) = in_flight.next() => done,
            };

            let mut items: Vec<PipelineItem> = Vec::new();
            match outcome {
                Ok(page) => {
                    let request::FetchedPage {
                        content_type,
                        headers: resp_headers,
                        body,
                        bytes,
                        rate_limited,
                        refused_destructive_redirect,
                    } = page;
                    if let Some(message) = refused_destructive_redirect {
                        refused_destructive += 1;
                        let _ = events.send(PipelineEvent::Error {
                            stage: self.name().to_owned(),
                            message,
                        });
                    }
                    if rate_limited {
                        backoff_strikes = (backoff_strikes + 1).min(5);
                        let _ = events.send(PipelineEvent::Error {
                            stage: self.name().to_owned(),
                            message: format!(
                                "rate-limited (429/503); backing off (strike {backoff_strikes})"
                            ),
                        });
                    } else {
                        backoff_strikes = backoff_strikes.saturating_sub(1);
                    }
                    let kind = detect_kind(&url, &content_type);
                    // Discover references before `body` moves downstream.
                    // Wasm is binary: none of the HTML/script/sourcemap
                    // regexes apply to it, so skip discovery entirely.
                    let (scripts, links, smap) = if kind == ContentKind::Wasm {
                        (Vec::new(), Vec::new(), None)
                    } else if kind == ContentKind::Html {
                        let mut discovery_dropped = 0usize;
                        let mut capture = |re: &regex::Regex| {
                            let (found, dropped) = capture_group1_capped(re, &body);
                            discovery_dropped += dropped;
                            found
                        };
                        let mut links = if depth < max_depth {
                            capture(&link_re)
                        } else {
                            Vec::new()
                        };
                        if depth < max_depth {
                            links.extend(capture(&loc_re));
                        }
                        let mut scripts = capture(&script_re);
                        scripts.extend(capture(&manifest_re));
                        scripts.extend(capture(&sw_register_re));
                        scripts.extend(capture(&modulepreload_re));
                        frontier.note_dropped(discovery_dropped);
                        (scripts, links, None)
                    } else if kind == ContentKind::JavaScript {
                        // TECH-8: chunks/bundles this script references
                        // (dynamic import, manifest strings) enter the
                        // frontier as assets, bounded by asset depth.
                        let scripts = if asset_depth < ctx.opsec.max_asset_depth {
                            discover_js_assets(&body)
                        } else {
                            Vec::new()
                        };
                        (scripts, Vec::new(), sourcemap_ref(&sourcemap_re, &body))
                    } else {
                        (Vec::new(), Vec::new(), sourcemap_ref(&sourcemap_re, &body))
                    };

                    items.push(PipelineItem::Content {
                        url: Some(url.clone()),
                        kind,
                        body,
                        headers: resp_headers,
                        bytes,
                    });

                    enqueue(
                        &mut frontier,
                        &mut discover_seq,
                        &visited,
                        &ctx.mission.scope,
                        &url,
                        &scripts,
                        depth,
                        // A page's scripts are asset level 1; a script's
                        // chunks are one level deeper than the script.
                        if kind == ContentKind::Html {
                            1
                        } else {
                            asset_depth + 1
                        },
                        ResourceHint::Script,
                    );
                    enqueue(
                        &mut frontier,
                        &mut discover_seq,
                        &visited,
                        &ctx.mission.scope,
                        &url,
                        &links,
                        depth + 1,
                        0,
                        ResourceHint::Link,
                    );

                    if let Some(map_ref) = smap {
                        // Source-map fetch runs inline on completion;
                        // in-flight fetches keep going meanwhile. It
                        // draws on the same literal GET budget.
                        let map_items = process_sourcemap(
                            &client,
                            &url,
                            &map_ref,
                            &ctx.mission.scope,
                            &budget,
                            &events,
                            self.name(),
                            max_body_bytes,
                            &fetch_auth,
                            &ctx.cancel,
                        )
                        .await;
                        items.extend(map_items);
                    }
                }
                Err(e) => {
                    // A cancellation abort is not a fetch failure and
                    // must not poison the coverage verdict below.
                    if !ctx.cancel.is_cancelled() {
                        failed += 1;
                        if first_error.is_none() {
                            first_error = Some(e.to_string());
                        }
                    }
                    let _ = events.send(PipelineEvent::Error {
                        stage: self.name().to_owned(),
                        message: e.to_string(),
                    });
                }
            }
            ready.insert(seq, items);

            // Emit contiguous sequences downstream.
            while let Some(items) = ready.remove(&emit_seq) {
                emit_seq += 1;
                for item in items {
                    if out.send(item).await.is_err() {
                        return Ok(());
                    }
                    processed += 1;
                }
                let _ = events.send(PipelineEvent::Progress {
                    stage: self.name().to_owned(),
                    processed,
                });
            }
        }

        let _ = events.send(PipelineEvent::StageCompleted {
            stage: self.name().to_owned(),
            emitted: processed,
        });
        // Zero coverage is a stage error, not a clean scan: every seed
        // failed (DNS/TLS/connect), was refused out of scope, or no seed
        // was fetchable at all. Returning Ok here would hand CI an empty
        // report indistinguishable from a healthy target with no findings.
        // Partial coverage (some resources fetched, some failed) stays Ok;
        // the failures were already emitted as error events. Cancellation
        // is reported by the caller through the token, not as an error.
        if frontier.dropped() > 0 && processed > 0 && !ctx.cancel.is_cancelled() {
            return Err(WebrevError::Fetch(format!(
                "crawl frontier truncated: {} candidate(s) dropped at the frontier bound;                  coverage incomplete",
                frontier.dropped()
            )));
        }
        if processed == 0 && !ctx.cancel.is_cancelled() {
            let detail = first_error
                .as_deref()
                .map_or_else(String::new, |e| format!("; first error: {e}"));
            return Err(WebrevError::Fetch(format!(
                "no resources fetched: {failed} fetch failure(s), \
                 {refused_out_of_scope} out-of-scope refusal(s), \
                 {refused_destructive} destructive-redirect refusal(s), \
                 budget {}/{max_pages} GET(s) used{detail}",
                max_pages - budget.remaining()
            )));
        }
        Ok(())
    }
}
