//! The dynamic-capture driver: [`run_dynamic_with_report`], the sequential
//! launch \u2192 intercept \u2192 dwell \u2192 collect session behind
//! [`super::run_dynamic`]. Helpers, timeouts and interaction scripts live
//! in the parent module.

use super::{
    auth_continue_headers, auth_origins_from_seeds, browser_err, browser_request_allowed,
    count_interactive_script, count_selects_script, describe_script, describe_select_script,
    destructive_keyword, explore, hooks, interaction_refusal, request_refusal,
    select_change_attributed_script, should_close_target, with_timeout, with_timeout_dur,
    AbortOnDrop, BrowserPool, BrowserProfile, CancellationToken, ContinueRequestParams,
    ControlDescription, DomInvaderCoverage, DynamicRunReport, EnableParams, ErrorReason,
    EventRequestPaused, FailRequestParams, InteractionPolicy, NetworkCapture, RefusalLog,
    RefusedInteraction, Result, Scope, SelectDescription, SessionId, SetGeolocationOverrideParams,
    SetTimezoneOverrideParams, ACQUIRE_TIMEOUT, CLEAR_TRIGGER_SCRIPT, CLICK_ATTRIBUTED_SCRIPT,
    CLICK_SETTLE, INTERACTION_STEP, INTERCEPT_TIMEOUT, MARK_PENDING_SEEN_SCRIPT,
    MAX_CLICKS_PER_PASS, MAX_REFUSED_INTERACTIONS, SESSION_SLACK,
};
use futures::StreamExt;
use std::collections::BTreeSet;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};

/// Run dynamic capture with refusal evidence. Use this API when interpreting
/// coverage: policy-refused intents are recorded separately from endpoints.
/// `ObserveOnly` disables driven interactions and unsafe HTTP methods; it cannot
/// guarantee an application has no side effects on GET or through page scripts.
///
/// The future is boxed: the sequential driver state is ~16 KiB, and an
/// unboxed future that large bloats every caller's future (clippy
/// `large_futures` on the pinned CI toolchain).
#[must_use]
#[allow(clippy::double_must_use)] // newer clippy: Pin<Box<dyn Future>> is already must_use
pub fn run_dynamic_with_report<'a>(
    pool: &'a BrowserPool,
    profile: &'a BrowserProfile,
    url: &'a str,
    duration: Duration,
    session: SessionId,
    cancel: CancellationToken,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<DynamicRunReport>> + Send + 'a>> {
    Box::pin(run_dynamic_with_report_inner(
        pool, profile, url, duration, session, cancel,
    ))
}

async fn run_dynamic_with_report_inner(
    pool: &BrowserPool,
    profile: &BrowserProfile,
    url: &str,
    duration: Duration,
    session: SessionId,
    cancel: CancellationToken,
) -> Result<DynamicRunReport> {
    profile.auth.validate()?;
    let scope = profile.scope.clone().unwrap_or_else(|| {
        Scope::host_of(url).map_or_else(Scope::default, |host| Scope::new(vec![host], vec![]))
    });
    if !browser_request_allowed(&scope, url) {
        return Err(webrev_core::WebrevError::Config(format!(
            "dynamic seed out of scope: {}",
            webrev_core::redact_url(url)
        )));
    }
    let mut browser = with_timeout_dur(
        &cancel,
        ACQUIRE_TIMEOUT,
        pool.acquire_with_scope(profile, &scope),
    )
    .await?;
    // Reused profiles can have browser-background denials from the previous dwell.
    // Keep this report scoped to the current capture window.
    let _ = browser.take_refusals();
    let page = with_timeout(&cancel, browser.new_page("about:blank")).await?;
    let main_target_id = page.target_id().clone();
    let closed_targets = Arc::new(Mutex::new(0usize));
    let guard_overflow = Arc::new(AtomicBool::new(false));
    let guard_failed = Arc::new(AtomicBool::new(false));
    let interceptor_failed = Arc::new(AtomicBool::new(false));
    // Target guard: close popup/worker targets the policy cannot
    // intercept (ObserveOnly). Registered before navigation so no target
    // created by the page escapes it.
    let target_guard = if profile.interaction_policy == InteractionPolicy::ObserveOnly {
        if let Ok(mut created) = with_timeout(&cancel, browser.target_created_listener()).await {
            let policy = profile.interaction_policy;
            // The guard needs to close targets through the browser;
            // it borrows a second pool handle to the same browser via
            // the page's browser connection is not exposed, so closing
            // goes through a dedicated task fed by this listener and
            // the shared `browser` handle below.
            // Bounded: a popup flood must not queue target ids
            // without limit. Overflow fails the session closed
            // (checked in the dwell loop) rather than letting
            // uninterceptable targets accumulate.
            let (tx, rx) = tokio::sync::mpsc::channel::<
                chromiumoxide::cdp::browser_protocol::target::TargetId,
            >(256);
            let guard_overflow = Arc::clone(&guard_overflow);
            let listener = tokio::spawn(async move {
                while let Some(event) = created.next().await {
                    let info = &event.target_info;
                    if should_close_target(policy, &info.r#type, info.target_id == main_target_id)
                        && tx.try_send(info.target_id.clone()).is_err()
                    {
                        guard_overflow.store(true, Ordering::SeqCst);
                    }
                }
            });
            Some((AbortOnDrop(listener), rx))
        } else {
            // ObserveOnly without its target guard is not
            // ObserveOnly: fail the session closed below (through
            // the normal cleanup path) instead of navigating.
            guard_failed.store(true, Ordering::SeqCst);
            None
        }
    } else {
        None
    };

    let mut target_guard = target_guard;
    let result = async {
        if guard_failed.load(Ordering::SeqCst) {
            return Err(webrev_core::WebrevError::Browser(
                "popup/worker target guard unavailable; session aborted fail-closed".into(),
            ));
        }
        // Fetch interception pauses every request before network I/O, including
        // redirects, scripts, images and XHR. WebSocket handshakes bypass CDP
        // Fetch interception and are enforced separately by the scoped egress proxy.
        let mut paused = with_timeout(&cancel, page.event_listener::<EventRequestPaused>()).await?;
        let intercept_page = page.clone();
        let intercept_scope = scope.clone();
        let auth_origins = if profile.auth_origins.is_empty() {
            auth_origins_from_seeds(&[url.to_owned()])
        } else {
            profile.auth_origins.clone()
        };
        let auth_headers = profile.auth.effective_headers();
        let refusals = Arc::new(Mutex::new(RefusalLog::default()));
        let captured_refusals = Arc::clone(&refusals);
        let interaction_policy = profile.interaction_policy;
        let intercept_failed = Arc::clone(&interceptor_failed);
        let interceptor = tokio::spawn(async move {
            while let Some(event) = paused.next().await {
                let refusal = request_refusal(
                    browser_request_allowed(&intercept_scope, &event.request.url),
                    interaction_policy,
                    &event.request.method,
                );
                if let Some(reason) = refusal {
                    if let Ok(mut captured) = captured_refusals.lock() {
                        captured.record(&event.request.url, &event.request.method, reason);
                    }
                }
                let answer = async {
                    if refusal.is_none() {
                        let mut params = ContinueRequestParams::new(event.request_id.clone());
                        params.headers = auth_continue_headers(
                            &auth_origins,
                            &auth_headers,
                            &event.request.url,
                            event.request.headers.inner(),
                        );
                        intercept_page.execute(params).await.map(|_| ())
                    } else {
                        intercept_page
                            .execute(FailRequestParams::new(
                                event.request_id.clone(),
                                ErrorReason::BlockedByClient,
                            ))
                            .await
                            .map(|_| ())
                    }
                };
                // Fail closed: a dead or stalled interceptor leaves
                // requests paused forever. Declare failure and let the
                // dwell loop abort the session (page closed, browser
                // discarded) instead of waving traffic through.
                if !matches!(
                    tokio::time::timeout(INTERCEPT_TIMEOUT, answer).await,
                    Ok(Ok(()))
                ) {
                    intercept_failed.store(true, Ordering::SeqCst);
                    break;
                }
            }
        });
        let interceptor = AbortOnDrop(interceptor);

        with_timeout(
            &cancel,
            page.evaluate_on_new_document(profile.init_script()),
        )
        .await?;
        with_timeout(
            &cancel,
            page.evaluate_on_new_document(hooks::INSTALL_HOOKS.to_owned()),
        )
        .await?;
        // DOM Invader lite (TECH-5): sink hooks + per-run canary.
        // Enabled by default only in Explore; ObserveOnly needs the
        // explicit opt-in on the profile.
        let canary = profile.dom_invader_enabled().then(hooks::Canary::new);
        if let Some(canary) = &canary {
            with_timeout(
                &cancel,
                page.evaluate_on_new_document(hooks::sink_hooks_script(canary)),
            )
            .await?;
        }
        with_timeout(
            &cancel,
            page.execute(SetTimezoneOverrideParams::new(profile.timezone.clone())),
        )
        .await?;
        if let Some((latitude, longitude)) = profile.geolocation {
            let geo = SetGeolocationOverrideParams::builder()
                .latitude(latitude)
                .longitude(longitude)
                .accuracy(10.0)
                .build();
            with_timeout(&cancel, page.execute(geo)).await?;
        }
        with_timeout(&cancel, page.execute(EnableParams::default())).await?;

        // Authenticated context: credentials are injected by the Fetch
        // interceptor above, per request, only to seeded origins.
        let capture = with_timeout(&cancel, NetworkCapture::start(&page, &cancel)).await?;

        with_timeout(&cancel, page.goto(url)).await?;

        // Active dwell: repeatedly scroll and click not-yet-examined clickable
        // elements, attributing each click to the UI element that caused it
        // (see `CLICK_ATTRIBUTED_SCRIPT`), until the deadline or cancellation.
        // Every examined element is marked `data-webrev-seen` (clicked or
        // refused alike) so each pass makes fresh progress through the page's
        // controls instead of repeatedly re-examining the first
        // `MAX_CLICKS_PER_PASS` while later ones are never reached.
        let deadline = Instant::now() + duration;
        let mut seen_states: BTreeSet<u64> = BTreeSet::new();
        let mut states_deduped = 0usize;
        let mut refused_interactions: Vec<RefusedInteraction> = Vec::new();
        let mut refused_interaction_count = 0usize;
        let mut refused_seen: BTreeSet<(String, String)> = BTreeSet::new();
        while Instant::now() < deadline && !cancel.is_cancelled() {
            // Watchdog: interceptor death or target-guard overflow
            // means requests may be paused unanswered or targets
            // unintercepted. Fail closed, do not keep dwelling.
            if interceptor_failed.load(Ordering::SeqCst) || interceptor.is_finished() {
                return Err(webrev_core::WebrevError::Browser(
                    "fetch interceptor failed; session aborted fail-closed".into(),
                ));
            }
            if guard_overflow.load(Ordering::SeqCst) {
                return Err(webrev_core::WebrevError::Browser(
                    "popup/worker target guard overflowed; session aborted fail-closed".into(),
                ));
            }
            // Close popup/worker targets queued by the guard.
            if let Some((_, rx)) = target_guard.as_mut() {
                while let Ok(target_id) = rx.try_recv() {
                    if browser.close_target(target_id).await.is_ok() {
                        if let Ok(mut count) = closed_targets.lock() {
                            *count += 1;
                        }
                    } else {
                        guard_overflow.store(true, Ordering::SeqCst);
                    }
                }
            }
            // SPA state dedup (TECH-9): fingerprint the structural
            // state and count repeats. Controls are already
            // seen-marked so they are not re-clicked; the fingerprint
            // is what the coverage evidence reports, and the canary
            // probes below run once, not per state.
            if profile.interaction_policy == InteractionPolicy::Explore {
                if let Ok(value) =
                    with_timeout(&cancel, page.evaluate(explore::STATE_FINGERPRINT_SCRIPT)).await
                {
                    if let Ok(fingerprint) = value.into_value::<String>() {
                        if !seen_states.insert(explore::state_hash(&fingerprint)) {
                            states_deduped += 1;
                        }
                    }
                }
            }
            let count: usize = if profile.interaction_policy == InteractionPolicy::Explore {
                with_timeout(&cancel, page.evaluate(count_interactive_script()))
                    .await
                    .ok()
                    .and_then(|v| v.into_value().ok())
                    .unwrap_or(0)
            } else {
                0
            };
            let clicks = count.min(MAX_CLICKS_PER_PASS);
            for _ in 0..clicks {
                if cancel.is_cancelled() || Instant::now() >= deadline {
                    break;
                }
                // Decide before clicking: destructive-looking controls and
                // non-GET form submits are recorded, never clicked. Index 0:
                // marking each examined element `data-webrev-seen` drops it
                // from the live NodeList, so the next not-yet-examined
                // element is always back at index 0.
                let described: Option<ControlDescription> =
                    with_timeout(&cancel, page.evaluate(describe_script(0)))
                        .await
                        .ok()
                        .and_then(|v| v.into_value::<String>().ok())
                        .and_then(|json| serde_json::from_str(&json).ok());
                let Some(control) = described else {
                    // Cannot inspect the control: do not click blind.
                    continue;
                };
                if let Some(reason) = interaction_refusal(&control.text, control.form) {
                    let _ = with_timeout(&cancel, page.evaluate(MARK_PENDING_SEEN_SCRIPT)).await;
                    let key = (control.label.clone(), reason.clone());
                    if refused_seen.insert(key) {
                        refused_interaction_count += 1;
                        if refused_interactions.len() < MAX_REFUSED_INTERACTIONS {
                            refused_interactions.push(RefusedInteraction {
                                label: control.label.chars().take(60).collect(),
                                reason,
                            });
                        }
                    }
                    continue;
                }
                let _ = with_timeout(&cancel, page.evaluate(CLICK_ATTRIBUTED_SCRIPT)).await;
                tokio::select! {
                    () = cancel.cancelled() => break,
                    () = tokio::time::sleep(CLICK_SETTLE) => {},
                }
                let _ = with_timeout(&cancel, page.evaluate(CLEAR_TRIGGER_SCRIPT)).await;
            }

            // Same pass, a second not-yet-examined-element budget: <select>
            // dropdowns, which aren't "clicked" (see `SELECT_SELECTOR`).
            let select_count: usize = if profile.interaction_policy == InteractionPolicy::Explore {
                with_timeout(&cancel, page.evaluate(count_selects_script()))
                    .await
                    .ok()
                    .and_then(|v| v.into_value().ok())
                    .unwrap_or(0)
            } else {
                0
            };
            let selects = select_count.min(MAX_CLICKS_PER_PASS);
            for _ in 0..selects {
                if cancel.is_cancelled() || Instant::now() >= deadline {
                    break;
                }
                let described: Option<SelectDescription> =
                    with_timeout(&cancel, page.evaluate(describe_select_script(0)))
                        .await
                        .ok()
                        .and_then(|v| v.into_value::<String>().ok())
                        .and_then(|json| serde_json::from_str(&json).ok());
                let Some(select) = described else {
                    continue;
                };
                // The select's own identity (id/name/aria-label) is refused
                // outright, same as a click target, regardless of its options.
                if let Some(reason) = interaction_refusal(&select.self_text, false) {
                    let _ = with_timeout(&cancel, page.evaluate(MARK_PENDING_SEEN_SCRIPT)).await;
                    let key = (select.label.clone(), reason.clone());
                    if refused_seen.insert(key) {
                        refused_interaction_count += 1;
                        if refused_interactions.len() < MAX_REFUSED_INTERACTIONS {
                            refused_interactions.push(RefusedInteraction {
                                label: select.label.chars().take(60).collect(),
                                reason,
                            });
                        }
                    }
                    continue;
                }
                // Pick the first option that both changes something (not
                // already selected) and isn't destructive-looking on its own
                // terms; a select with no such option (e.g. its only other
                // option reads "Delete all") is left untouched.
                let choice = select
                    .options
                    .iter()
                    .find(|option| !option.selected && destructive_keyword(&option.text).is_none());
                let Some(option) = choice else {
                    let _ = with_timeout(&cancel, page.evaluate(MARK_PENDING_SEEN_SCRIPT)).await;
                    continue;
                };
                let _ = with_timeout(
                    &cancel,
                    page.evaluate(select_change_attributed_script(option.index)),
                )
                .await;
                tokio::select! {
                    () = cancel.cancelled() => break,
                    () = tokio::time::sleep(CLICK_SETTLE) => {},
                }
                let _ = with_timeout(&cancel, page.evaluate(CLEAR_TRIGGER_SCRIPT)).await;
            }

            tokio::select! {
                () = cancel.cancelled() => break,
                () = tokio::time::sleep(INTERACTION_STEP) => {},
            }
        }

        if let Some((_, rx)) = target_guard.as_mut() {
            while let Ok(target_id) = rx.try_recv() {
                if browser.close_target(target_id).await.is_ok() {
                    if let Ok(mut count) = closed_targets.lock() {
                        *count += 1;
                    }
                } else {
                    guard_overflow.store(true, Ordering::SeqCst);
                }
            }
        }
        if guard_overflow.load(Ordering::SeqCst) {
            return Err(webrev_core::WebrevError::Browser(
                "popup/worker target guard overflowed; session aborted fail-closed".into(),
            ));
        }
        // DOM Invader probes (TECH-5/9), bounded and after the click
        // dwell so they run against the explored state: fragment,
        // postMessage, storage and form-fill on this document, then
        // the query vector as a final navigation. Sink hits are
        // collected before the navigation (records are per-document)
        // and merged with the query document's.
        let mut dom_coverage = DomInvaderCoverage {
            enabled: canary.is_some(),
            states_seen: seen_states.len(),
            states_deduped,
            ..DomInvaderCoverage::default()
        };
        let mut sink_hits: Vec<hooks::SinkHit> = Vec::new();
        if let Some(canary) = &canary {
            if !cancel.is_cancelled() {
                for (vector, script) in [
                    ("fragment", explore::fragment_probe_script(canary)),
                    ("postmessage", explore::postmessage_probe_script(canary)),
                    ("storage", explore::storage_probe_script(canary)),
                ] {
                    if with_timeout(&cancel, page.evaluate(script)).await.is_ok() {
                        dom_coverage.probes_run.push(vector.to_owned());
                    }
                    tokio::select! {
                        () = cancel.cancelled() => break,
                        () = tokio::time::sleep(CLICK_SETTLE) => {},
                    }
                }
                if !cancel.is_cancelled() {
                    if let Ok(value) =
                        with_timeout(&cancel, page.evaluate(explore::form_fill_script(canary)))
                            .await
                    {
                        dom_coverage.forms_filled = value.into_value::<usize>().unwrap_or(0);
                        dom_coverage.probes_run.push("form".to_owned());
                    }
                    tokio::select! {
                        () = cancel.cancelled() => {},
                        () = tokio::time::sleep(CLICK_SETTLE) => {},
                    }
                }
                if let Ok(value) =
                    with_timeout(&cancel, page.evaluate(hooks::COLLECT_SINK_HOOKS)).await
                {
                    if let Ok(raw) = value.into_value::<String>() {
                        let log = hooks::SinkLog::parse(&raw);
                        dom_coverage.sink_records_dropped += log.dropped;
                        sink_hits.extend(log.records);
                    }
                }
                if !cancel.is_cancelled() {
                    if let Some(query_url) = explore::query_probe_url(url, canary) {
                        if browser_request_allowed(&scope, &query_url)
                            && with_timeout(&cancel, page.goto(query_url.as_str()))
                                .await
                                .is_ok()
                        {
                            dom_coverage.probes_run.push("query".to_owned());
                            tokio::select! {
                                () = cancel.cancelled() => {},
                                () = tokio::time::sleep(Duration::from_millis(500)) => {},
                            }
                            if let Ok(value) =
                                with_timeout(&cancel, page.evaluate(hooks::COLLECT_SINK_HOOKS))
                                    .await
                            {
                                if let Ok(raw) = value.into_value::<String>() {
                                    let log = hooks::SinkLog::parse(&raw);
                                    dom_coverage.sink_records_dropped += log.dropped;
                                    sink_hits.extend(log.records);
                                }
                            }
                        }
                    }
                }
            }
            dom_coverage.sink_hits = sink_hits.len();
        }
        // Read back the hook log, then stop capturing.
        let raw: String = with_timeout(&cancel, page.evaluate(hooks::COLLECT_HOOKS))
            .await?
            .into_value()
            .map_err(browser_err)?;
        interceptor.abort();
        let (mut findings, capture_truncation) =
            capture.findings(&raw, url, &scope, session, interaction_policy);
        if let Some(canary) = &canary {
            findings.extend(hooks::sink_findings(&sink_hits, url, session, canary));
            // The query probe URL itself is captured as an endpoint, and
            // the page may re-emit the token in later requests: no
            // finding from this run may carry it in clear.
            for finding in &mut findings {
                canary.scrub_finding(finding);
            }
        }

        let mut captured = refusals
            .lock()
            .map(|captured| captured.clone())
            .unwrap_or_default();
        captured.merge(browser.take_refusals());
        if let Some(canary) = &canary {
            for refused in &mut captured.requests {
                refused.url = canary.scrub_text(&refused.url);
                refused.method = canary.scrub_text(&refused.method);
            }
            for refused in &mut refused_interactions {
                refused.label = canary.scrub_text(&refused.label);
                refused.reason = canary.scrub_text(&refused.reason);
            }
        }
        Ok(DynamicRunReport {
            findings,
            refused_requests: captured.requests,
            refused_request_count: captured.count,
            refused_interactions,
            refused_interaction_count,
            closed_target_count: closed_targets
                .lock()
                .map(|count| *count)
                .unwrap_or_default(),
            capture_truncation,
            dom_invader: dom_coverage,
        })
    };
    let (result, session_timed_out) =
        match tokio::time::timeout(duration + SESSION_SLACK, result).await {
            Ok(result) => (result, false),
            Err(_) => (
                Err(webrev_core::WebrevError::Browser(
                    "dynamic session exceeded its global time bound; aborted fail-closed".into(),
                )),
                true,
            ),
        };
    if interceptor_failed.load(Ordering::SeqCst)
        || guard_overflow.load(Ordering::SeqCst)
        || guard_failed.load(Ordering::SeqCst)
        || session_timed_out
    {
        // A failed session may leave the page/browser wedged; do not
        // return it to the reusable pool.
        browser.discard();
    }
    // Cleanup uses a fresh token so mission cancellation cannot skip tab closure.
    // A failed close discards the browser rather than returning an active page
    // to the reusable pool.
    let closed = with_timeout(&CancellationToken::new(), page.close()).await;
    if closed.is_err() {
        browser.discard();
    }
    match result {
        Err(error) => Err(error),
        Ok(report) => closed.map(|()| report),
    }
}
