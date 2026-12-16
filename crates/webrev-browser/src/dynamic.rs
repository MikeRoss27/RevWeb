// crates/webrev-browser/src/dynamic.rs
//! The dynamic-analysis entry point: drive a page for a bounded dwell time and
//! return the endpoints observed via injected hooks and CDP network capture.

mod capture;
mod explore;
mod provenance;

pub use capture::CaptureTruncation;

use self::capture::{AbortOnDrop, NetworkCapture};
use crate::hooks;
use crate::policy::{
    destructive_keyword, interaction_refusal, request_refusal, DomInvaderCoverage,
    DynamicRunReport, InteractionPolicy, RefusalLog, RefusedInteraction,
};
use crate::pool::BrowserPool;
use crate::profile::BrowserProfile;
use chromiumoxide::cdp::browser_protocol::emulation::{
    SetGeolocationOverrideParams, SetTimezoneOverrideParams,
};
use chromiumoxide::cdp::browser_protocol::fetch::{
    ContinueRequestParams, EventRequestPaused, FailRequestParams, HeaderEntry,
};
use chromiumoxide::cdp::browser_protocol::network::{EnableParams, ErrorReason};
use futures::StreamExt;
use std::collections::BTreeSet;
use std::fmt::Display;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use webrev_core::{auth_origin_allows, auth_origins_from_seeds, Finding, Result, Scope, SessionId};

fn browser_request_allowed(scope: &Scope, url: &str) -> bool {
    if url.starts_with("about:") || url.starts_with("data:") || url.starts_with("blob:") {
        return true;
    }
    // Canonical WHATWG parsing inside the scope gate: userinfo, backslash
    // and numeric-IP spellings are judged as the host Chromium will use.
    scope.allows_browser_url(url)
}

/// Headers to continue a paused request with, when operator credentials
/// apply: the request's own headers with the auth headers merged over them.
/// `None` (continue untouched, no credentials) unless the request's exact
/// origin is a seeded origin — a sibling subdomain or an `https`→`http`
/// downgrade inside scope receives no auth. This replaces
/// `Network.setExtraHTTPHeaders`, which attached credentials to *every*
/// request including WebSocket handshakes to any in-scope host; the
/// trade-off is that operator auth headers no longer ride WebSocket
/// handshakes (Fetch interception does not see them), while cookies the
/// site itself set still do.
fn auth_continue_headers(
    auth_origins: &[String],
    auth_headers: &[(String, String)],
    request_url: &str,
    original: &serde_json::Value,
) -> Option<Vec<HeaderEntry>> {
    if auth_headers.is_empty() || !auth_origin_allows(auth_origins, request_url) {
        return None;
    }
    let original = original.as_object()?;
    let mut entries: Vec<HeaderEntry> = original
        .iter()
        .filter_map(|(name, value)| {
            value
                .as_str()
                .map(|value| HeaderEntry::new(name.clone(), value.to_owned()))
        })
        .filter(|entry| {
            !auth_headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case(&entry.name))
        })
        .collect();
    entries.extend(
        auth_headers
            .iter()
            .map(|(name, value)| HeaderEntry::new(name.clone(), value.clone())),
    );
    Some(entries)
}

/// Whether a newly created target must be closed because the policy
/// cannot intercept it. Fetch interception is attached to the main page
/// session only; popup and worker targets would otherwise run with no
/// method policy (scope still applies at the egress proxy). In
/// `ObserveOnly` they are closed on creation; in `Explore` they are left
/// alone (their requests pause unanswered at Fetch interception or go
/// through the scoped proxy — see the coverage limitation text).
fn should_close_target(policy: InteractionPolicy, target_type: &str, is_main: bool) -> bool {
    // Fail closed on every non-main target type except the browser
    // itself: dedicated workers (`worker`), tabs, OOPIF iframes and
    // worklets are not Fetch-intercepted either, and a future CDP type
    // must not become a silent policy bypass by omission from a list.
    !is_main && policy == InteractionPolicy::ObserveOnly && target_type != "browser"
}

fn browser_err<E: Display>(e: E) -> webrev_core::WebrevError {
    webrev_core::WebrevError::Browser(e.to_string())
}

/// Race a CDP call (navigation/evaluation) against [`CDP_CALL_TIMEOUT`] and
/// `cancel`, so a stalled page or an unresponsive CDP command cannot hang
/// `run_dynamic` past the mission's cancellation/dwell budget.
async fn with_timeout<F, T, E>(cancel: &CancellationToken, fut: F) -> Result<T>
where
    F: std::future::Future<Output = std::result::Result<T, E>>,
    E: Display,
{
    with_timeout_dur(cancel, CDP_CALL_TIMEOUT, fut).await
}

/// [`with_timeout`] with an explicit bound, for setup steps whose
/// legitimate duration differs (browser launch vs a CDP round-trip).
async fn with_timeout_dur<F, T, E>(cancel: &CancellationToken, bound: Duration, fut: F) -> Result<T>
where
    F: std::future::Future<Output = std::result::Result<T, E>>,
    E: Display,
{
    tokio::select! {
        res = tokio::time::timeout(bound, fut) => match res {
            Ok(inner) => inner.map_err(browser_err),
            Err(_) => Err(webrev_core::WebrevError::Browser(
                "CDP call timed out".to_owned(),
            )),
        },
        () = cancel.cancelled() => Err(webrev_core::WebrevError::Cancelled),
    }
}

/// Upper bound on any single CDP round-trip (navigation or script
/// evaluation). A page that never finishes loading, or whose JS busy-loops,
/// would otherwise hang `run_dynamic` forever since the dwell-deadline is
/// only checked *between* awaits, not during one.
const CDP_CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// Bound on acquiring a pooled browser (launch may retry once
/// unsandboxed, each attempt bounded in the pool).
const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(90);
/// Bound on answering one paused Fetch request. On expiry the
/// interceptor is declared dead and the session fails closed: a paused
/// request must never wait forever, and must never be waved through.
const INTERCEPT_TIMEOUT: Duration = Duration::from_secs(10);
/// Slack over the dwell duration for the whole session (setup,
/// navigation, collection), each step also individually bounded.
const SESSION_SLACK: Duration = Duration::from_secs(180);

/// Interval between active-interaction passes.
const INTERACTION_STEP: Duration = Duration::from_millis(1500);
/// Settle time after a single attributed click, before the next one: long
/// enough for a typical XHR/fetch fired by the click to reach the hook.
const CLICK_SETTLE: Duration = Duration::from_millis(200);
/// Clickable elements attributed per interaction pass. Bounded so a page with
/// hundreds of buttons does not turn the dwell period into a linear scan.
const MAX_CLICKS_PER_PASS: usize = 10;
/// Clickable elements the active-interaction driver considers, excluding
/// ones it has already examined this dwell (see `data-webrev-seen` below).
/// Without the exclusion, a page with more clickable elements than
/// `MAX_CLICKS_PER_PASS` would have its first elements re-described and
/// re-clicked every pass for the whole dwell while later elements are never
/// reached at all.
///
/// Covers `<button>`, `[role=button]`, the native
/// `<input type=submit|button|reset>` forms, and the ARIA widget roles
/// (`checkbox`/`switch`/`menuitem`/`tab`/`option`) that custom component
/// libraries (React/MUI/Radix-style) commonly build on a plain `<div>` or
/// `<span>` with a click handler instead of a native control — previously
/// invisible to this driver entirely despite triggering the same kind of
/// app behavior as a `<button>` click. Deliberately *not* `role=link`:
/// that's meant to behave like an `<a>` (often a full navigation), a
/// different risk/behavior profile than the rest of this selector.
/// Deliberately *not* a generic `[onclick]` selector either: that would
/// also match non-control elements (a `<div onclick>` wrapping unrelated
/// content) and is a separate, larger decision about how much of the page
/// surface this engine actively touches.
const INTERACTIVE_SELECTOR: &str = "button:not([data-webrev-seen]), \
[role=button]:not([data-webrev-seen]), \
input[type=submit]:not([data-webrev-seen]), \
input[type=button]:not([data-webrev-seen]), \
input[type=reset]:not([data-webrev-seen]), \
[role=checkbox]:not([data-webrev-seen]), \
[role=switch]:not([data-webrev-seen]), \
[role=menuitem]:not([data-webrev-seen]), \
[role=tab]:not([data-webrev-seen]), \
[role=option]:not([data-webrev-seen])";

/// Scroll to the bottom (to trigger lazy loading) and report how many
/// not-yet-examined clickable elements remain on the page.
fn count_interactive_script() -> String {
    format!(
        r"(() => {{
  try {{ window.scrollTo(0, document.body.scrollHeight); }} catch (e) {{}}
  return document.querySelectorAll('{INTERACTIVE_SELECTOR}').length;
}})();"
    )
}

/// Maximum refused controls kept as evidence (the total is always counted).
const MAX_REFUSED_INTERACTIONS: usize = 256;

/// Describe the `index`-th not-yet-examined clickable element without
/// touching it: a JSON `{"label", "text", "form"}` where `text` joins
/// everything that could reveal intent (id, class, name, value, title,
/// aria-label, onclick, enclosing link and form action) and `form` is true
/// for a control that would submit a non-GET form. Returns `null` once
/// `index` is out of range. Stashes the element on `window.__webrev_pending`
/// so a later `click_attributed_script`/`mark_pending_seen_script` call acts
/// on the exact same element, since marking it `data-webrev-seen` (done by
/// those two, not here) would otherwise shift live `querySelectorAll`
/// indices out from under a second index-based lookup.
fn describe_script(index: usize) -> String {
    format!(
        r"(() => {{
  const el = document.querySelectorAll('{INTERACTIVE_SELECTOR}')[{index}];
  if (!el) return null;
  window.__webrev_pending = el;
  const form = el.form || el.closest('form');
  const method = form ? String(form.getAttribute('method') || 'get').toLowerCase() : 'get';
  // <button> defaults to type=submit; <input> defaults to type=button (only
  // type=submit actually submits). Both tags are covered by the same check.
  const defaultType = el.tagName === 'BUTTON' ? 'submit' : 'button';
  const submits = !!form && (el.getAttribute('type') || defaultType).toLowerCase() === 'submit';
  const anchor = el.closest('a');
  const icon = el.querySelector('svg title, img, use');
  const iconText = icon ? [icon.textContent, icon.getAttribute && icon.getAttribute('alt'),
    icon.getAttribute && (icon.getAttribute('href') || icon.getAttribute('xlink:href'))]
    .filter(Boolean).join(' ') : '';
  const describedBy = el.getAttribute('aria-describedby');
  const describedText = describedBy ? describedBy.split(/\s+/)
    .map(id => {{ const n = document.getElementById(id); return n ? n.textContent : ''; }})
    .join(' ') : '';
  const text = [el.id, el.className && el.className.baseVal !== undefined ? el.className.baseVal : el.className,
    el.getAttribute('name'), el.getAttribute('value'), el.getAttribute('title'),
    el.getAttribute('aria-label'), el.getAttribute('onclick'), el.getAttribute('formaction'),
    el.getAttribute('data-action'), el.getAttribute('data-testid'), el.getAttribute('data-test'),
    iconText, describedText,
    el.textContent, anchor && anchor.getAttribute('href'), form && form.getAttribute('action')]
    .filter(Boolean).join(' ');
  const label = (el.id && ('#' + el.id)) || el.getAttribute('aria-label')
    || (el.textContent || '').trim().slice(0, 40) || el.getAttribute('value') || el.tagName;
  return JSON.stringify({{ label: String(label), text: text.slice(0, 2000), form: submits && method !== 'get' }});
}})();"
    )
}

#[derive(serde::Deserialize)]
struct ControlDescription {
    label: String,
    text: String,
    form: bool,
}

/// Click the element `describe_script` last stashed on
/// `window.__webrev_pending` (never a link, to avoid navigating away),
/// marking it `data-webrev-seen` and setting `window.__webrev_trigger` to a
/// short label derived from it so any network call the click causes is
/// attributed to it (see [`crate::hooks::INSTALL_HOOKS`]). Returns `false`
/// if nothing is pending.
const CLICK_ATTRIBUTED_SCRIPT: &str = r"(() => {
  const el = window.__webrev_pending;
  window.__webrev_pending = null;
  if (!el) return false;
  el.setAttribute('data-webrev-seen', '1');
  const label = (el.id && ('#' + el.id))
    || el.getAttribute('aria-label')
    || (el.textContent || '').trim().slice(0, 40)
    || el.tagName;
  window.__webrev_trigger = String(label);
  try { el.click(); } catch (e) {}
  return true;
})();";

/// Mark the pending element `data-webrev-seen` without clicking it: used for
/// a control `describe_script` found but the policy refused to click, so it
/// is not re-examined (and does not keep occupying a pass's click budget)
/// every subsequent pass for the rest of the dwell.
const MARK_PENDING_SEEN_SCRIPT: &str = r"(() => {
  const el = window.__webrev_pending;
  window.__webrev_pending = null;
  if (el) el.setAttribute('data-webrev-seen', '1');
  return true;
})();";

/// Clear the active trigger label once its settle window has elapsed.
const CLEAR_TRIGGER_SCRIPT: &str = "window.__webrev_trigger = null;";

/// `<select>` dropdowns the active-interaction driver considers, excluding
/// ones already examined this dwell. Kept separate from
/// `INTERACTIVE_SELECTOR`: a `<select>` is not meaningfully "clicked" (that
/// just opens/closes the native dropdown UI in a real browser) — the useful
/// interaction is choosing a different option and firing `change`.
const SELECT_SELECTOR: &str = "select:not([data-webrev-seen])";

/// Report how many not-yet-examined `<select>` elements remain on the page.
fn count_selects_script() -> String {
    format!(r"document.querySelectorAll('{SELECT_SELECTOR}').length")
}

/// Describe the `index`-th not-yet-examined `<select>` without touching it:
/// a JSON `{"label", "self_text", "options": [{"index", "text", "selected"}]}`.
/// `self_text` is the select's own identifying text (id/name/aria-label/title),
/// checked against the same destructive-keyword policy as a click target so a
/// `<select name="delete-confirmation">` is refused outright regardless of its
/// options. Each option's own `text` (its label plus its value) is checked
/// separately when choosing which option to switch to. Returns `null` once
/// `index` is out of range. Stashes the element on `window.__webrev_pending`,
/// same contract as `describe_script`.
fn describe_select_script(index: usize) -> String {
    format!(
        r"(() => {{
  const el = document.querySelectorAll('{SELECT_SELECTOR}')[{index}];
  if (!el) return null;
  window.__webrev_pending = el;
  const label = (el.id && ('#' + el.id)) || el.getAttribute('aria-label')
    || el.getAttribute('name') || el.tagName;
  const self_text = [el.id, el.getAttribute('name'), el.getAttribute('aria-label'),
    el.getAttribute('title')].filter(Boolean).join(' ');
  const options = Array.from(el.options).map((o, i) => ({{
    index: i,
    text: ((o.textContent || '').trim() + ' ' + (o.value || '')).trim(),
    selected: o.selected,
  }}));
  return JSON.stringify({{ label: String(label), self_text, options }});
}})();"
    )
}

#[derive(serde::Deserialize)]
struct SelectOption {
    index: usize,
    text: String,
    selected: bool,
}

#[derive(serde::Deserialize)]
struct SelectDescription {
    label: String,
    self_text: String,
    options: Vec<SelectOption>,
}

/// Switch the pending `<select>` (see `describe_select_script`) to the
/// option at `option_index` and fire `change`, marking it `data-webrev-seen`
/// and attributing any resulting network call the same way
/// `CLICK_ATTRIBUTED_SCRIPT` does for a click. Returns `false` if nothing is
/// pending or the option index is stale.
fn select_change_attributed_script(option_index: usize) -> String {
    format!(
        r"(() => {{
  const el = window.__webrev_pending;
  window.__webrev_pending = null;
  if (!el) return false;
  el.setAttribute('data-webrev-seen', '1');
  const option = el.options[{option_index}];
  if (!option) return false;
  const label = (el.id && ('#' + el.id))
    || el.getAttribute('aria-label')
    || el.getAttribute('name')
    || el.tagName;
  window.__webrev_trigger = String(label);
  el.value = option.value;
  try {{ el.dispatchEvent(new Event('change', {{ bubbles: true }})); }} catch (e) {{}}
  return true;
}})();"
    )
}

/// Load `url` under `profile`, let it run for `duration` (or until `cancel`),
/// then return the endpoints the page actually called.
///
/// Findings from the JS hooks are rated [`Confidence::High`](webrev_core::Confidence::High)
/// because the page invoked them. Findings seen only in CDP network traffic
/// are rated [`Confidence::Medium`](webrev_core::Confidence::Medium).
/// Captured URLs and payloads retain their original credential values.
pub async fn run_dynamic(
    pool: &BrowserPool,
    profile: &BrowserProfile,
    url: &str,
    duration: Duration,
    session: SessionId,
    cancel: CancellationToken,
) -> Result<Vec<Finding>> {
    Ok(
        run_dynamic_with_report(pool, profile, url, duration, session, cancel)
            .await?
            .findings,
    )
}

/// Run dynamic capture with refusal evidence. Use this API when interpreting
/// coverage: policy-refused intents are recorded separately from endpoints.
/// `ObserveOnly` disables driven interactions and unsafe HTTP methods; it cannot
/// guarantee an application has no side effects on GET or through page scripts.
pub async fn run_dynamic_with_report(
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
        match with_timeout(&cancel, browser.target_created_listener()).await {
            Ok(mut created) => {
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
                        if should_close_target(
                            policy,
                            &info.r#type,
                            info.target_id == main_target_id,
                        ) {
                            if tx.try_send(info.target_id.clone()).is_err() {
                                guard_overflow.store(true, Ordering::SeqCst);
                            }
                        }
                    }
                });
                Some((AbortOnDrop(listener), rx))
            }
            Err(_) => {
                // ObserveOnly without its target guard is not
                // ObserveOnly: fail the session closed below (through
                // the normal cleanup path) instead of navigating.
                guard_failed.store(true, Ordering::SeqCst);
                None
            }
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

#[cfg(test)]
#[path = "dynamic_tests.rs"]
mod tests;
