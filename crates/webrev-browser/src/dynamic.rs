// crates/webrev-browser/src/dynamic.rs
//! The dynamic-analysis entry point: drive a page for a bounded dwell time and
//! return the endpoints observed via injected hooks and CDP network capture.

mod capture;
mod explore;
mod provenance;
mod run;

pub use capture::CaptureTruncation;
pub use run::run_dynamic_with_report;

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
use std::fmt::Display;
use std::time::Duration;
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

#[cfg(test)]
#[path = "dynamic_tests.rs"]
mod tests;
