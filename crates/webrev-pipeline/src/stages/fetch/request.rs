//! HTTP client setup, retries and Retry-After handling.
use reqwest::{
    header::{HeaderName, HeaderValue, CONTENT_TYPE, LOCATION},
    redirect::Policy,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use webrev_core::{
    auth_origin_allows, auth_origins_from_seeds, OpsecConfig, Result, Scope, WebrevError,
};

/// Literal wire-GET budget for one crawl (`OpsecConfig::max_pages`).
///
/// Every HTTP request actually sent — first attempt, retry, redirect
/// hop, source-map fetch — must acquire one unit *before* sending, so
/// the number of GETs on the wire can never exceed the limit. (Before
/// this, one budget slot bought up to `MAX_ATTEMPTS` ×
/// (`MAX_REDIRECTS` + 1) GETs.) Recovered source-map sources also
/// acquire a unit each: they send nothing, but charging them keeps
/// the emitted-item bound the crawl always had. Units are acquired
/// only after every refusal check that precedes the send, and are
/// never returned: a spent unit is spent whether or not the GET
/// ultimately left the machine.
#[derive(Debug)]
pub(super) struct GetBudget {
    remaining: AtomicUsize,
}

impl GetBudget {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            remaining: AtomicUsize::new(limit),
        }
    }

    /// Take one unit if any remains. Fail-closed: `false` means the
    /// caller must not send.
    pub(super) fn try_acquire(&self) -> bool {
        // `try_update` is stable only since 1.95; MSRV is 1.89.
        #[allow(deprecated)]
        self.remaining
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
    }

    pub(super) fn remaining(&self) -> usize {
        self.remaining.load(Ordering::SeqCst)
    }
}

/// One fetched resource. `refused_destructive_redirect` carries the
/// operator-facing refusal message when a redirect destination looked
/// state-changing and was not followed: the redirect response itself
/// is the page, and the caller reports the coverage hole instead of
/// presenting the crawl as clean. No `Debug`: the body must never
/// ride into a log line by accident.
pub(super) struct FetchedPage {
    pub content_type: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    /// Raw bytes for a binary (wasm) response; `body` is empty then.
    pub bytes: Option<Vec<u8>>,
    /// Set once this URL ever drew a 429/503, even if a later attempt
    /// succeeded, so the caller can back off the whole crawl.
    pub rate_limited: bool,
    pub refused_destructive_redirect: Option<String>,
}

/// Hard per-request timeout.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// Maximum attempts per URL before giving up.
const MAX_ATTEMPTS: u32 = 3;

/// Maximum redirect hops followed manually (each hop re-checked against
/// scope, and auth re-evaluated against the hop's exact origin).
const MAX_REDIRECTS: usize = 5;

/// Operator credentials plus the exact seed origins they may be sent to.
/// Attached per request, never as client default headers: a default header
/// would ride along to every in-scope subdomain and across an
/// `https`→`http` downgrade redirect.
#[derive(Debug, Clone, Default)]
pub(super) struct FetchAuth {
    headers: Vec<(String, String)>,
    origins: Vec<String>,
}

impl FetchAuth {
    /// Origins come from the operator configuration when set, else from the
    /// mission seeds (the origins the operator explicitly seeded).
    pub(super) fn new(opsec: &OpsecConfig, seeds: &[String]) -> Self {
        let origins = if opsec.auth_origins.is_empty() {
            auth_origins_from_seeds(seeds)
        } else {
            opsec.auth_origins.clone()
        };
        Self {
            headers: opsec.auth.effective_headers(),
            origins,
        }
    }

    fn headers_for(&self, url: &str) -> &[(String, String)] {
        if auth_origin_allows(&self.origins, url) {
            &self.headers
        } else {
            &[]
        }
    }
}

pub(super) fn build_client(opsec: &OpsecConfig, scope: &Scope) -> Result<reqwest::Client> {
    // Fail-closed: a malformed auth header is an error before the scan, not
    // a silently dropped header and an unauthenticated crawl.
    opsec.auth.validate()?;
    let ua = opsec
        .rotation
        .user_agent_for(0)
        .unwrap_or("webrev")
        .to_owned();
    let mut builder = reqwest::Client::builder()
        .user_agent(ua)
        .timeout(REQUEST_TIMEOUT)
        // Never inherit the environment/system proxy: it would resolve and
        // connect outside the pinned, scope-validated DNS path (and breaks
        // loopback lab targets). Only an operator-configured --proxy below
        // is used.
        .no_proxy()
        .dns_resolver(crate::dns::pinned_resolver(
            scope.clone(),
            opsec.egress.proxy.as_deref(),
        ))
        // Redirects are followed manually in `fetch_with_retry` so every hop
        // is scope-checked and auth is re-evaluated per origin; reqwest's
        // own following would carry custom auth headers across hosts and
        // scheme downgrades.
        .redirect(Policy::none());
    if let Some(proxy) = &opsec.egress.proxy {
        let p = reqwest::Proxy::all(proxy).map_err(|e| {
            WebrevError::Config(format!(
                "invalid proxy {:?}: {}",
                webrev_core::redact_url(proxy),
                e.without_url()
            ))
        })?;
        builder = builder.proxy(p);
    }
    builder
        .build()
        .map_err(|e| WebrevError::Fetch(format!("building http client: {e}")))
}

/// Cap on how long a single `Retry-After` wait is allowed to block a wave.
pub(super) const MAX_RETRY_AFTER: Duration = Duration::from_secs(30);

/// Parse a `Retry-After` header value. Only the delay-seconds form is
/// handled (the HTTP-date form is rare for API rate limiting and not worth
/// the parsing surface here); an unparseable or absent header falls back to
/// the caller's exponential backoff.
pub(super) fn parse_retry_after(resp: &reqwest::Response) -> Option<Duration> {
    resp.headers()
        .get(HeaderName::from_static("retry-after"))
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|secs| Duration::from_secs(secs).min(MAX_RETRY_AFTER))
}

/// Whether a response must be treated as binary (never lossily decoded to
/// UTF-8 text): the URL ends in `.wasm`, or the response declares
/// `application/wasm`. Checked against both the URL and the content-type so a
/// `.wasm` served without the right header, or a wasm endpoint with no `.wasm`
/// extension, are both caught.
pub(super) fn is_wasm_response(url: &str, content_type: &str) -> bool {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    path.to_ascii_lowercase().ends_with(".wasm")
        || content_type
            .to_ascii_lowercase()
            .contains("application/wasm")
}

/// Read a response body in chunks, stopping (without erroring) once
/// `max_body_bytes` is reached. Unlike `Response::bytes()`/`Response::text()`,
/// this never buffers an unbounded amount of attacker- or
/// misconfiguration-controlled data: a pathologically large or slow-drip
/// response is truncated to the cap rather than read to completion, the same
/// bounded-read discipline `active::transport::read_bounded_body` already
/// applies to active-probe responses (there, exceeding the cap drops the
/// response entirely; here, the leading bytes are kept, since a crawled page
/// is read for extraction rather than as an exact proof).
pub(super) async fn read_bounded(
    mut resp: reqwest::Response,
    max_body_bytes: usize,
) -> std::result::Result<(Vec<u8>, bool), reqwest::Error> {
    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        let remaining = max_body_bytes.saturating_sub(bytes.len());
        if chunk.len() > remaining {
            bytes.extend_from_slice(&chunk[..remaining]);
            return Ok((bytes, true));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok((bytes, false))
}

/// Status, `Retry-After`, content type, string headers and the wasm
/// routing decision for one response, read before the body consumes it.
fn response_meta(
    resp: &reqwest::Response,
    url: &str,
) -> (
    reqwest::StatusCode,
    Option<Duration>,
    String,
    Vec<(String, String)>,
    bool,
) {
    let content_type = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|v| (name.as_str().to_owned(), v.to_owned()))
        })
        .collect();
    let is_wasm = is_wasm_response(url, &content_type);
    (
        resp.status(),
        parse_retry_after(resp),
        content_type,
        headers,
        is_wasm,
    )
}

/// Fetch `url`, retrying rate-limit/server/transport failures up to
/// [`MAX_ATTEMPTS`] attempts. `body` is always empty for a binary
/// (wasm) response — the raw bytes live in `bytes` instead, so a
/// binary body is never lossily decoded to UTF-8. The body is bounded
/// by `max_body_bytes` (`OpsecConfig::max_body_bytes`); a text body
/// past the cap is decoded from only its first `max_body_bytes`
/// bytes as UTF-8 with lossy replacement — identical to
/// `Response::text()`'s own fallback decoding whenever the response
/// declares no explicit non-UTF-8 charset, which is the common case
/// for the HTML/JS this scanner extracts from.
///
/// Budget: every GET sent (each attempt, each redirect hop) spends
/// one [`GetBudget`] unit acquired before sending. `first_reserved`
/// says the caller already acquired the unit for the first GET (the
/// crawl driver reserves at launch so a launched fetch is never
/// stillborn); retries and hops acquire their own. When the budget
/// runs out mid-retry, the last response/error is returned as-is —
/// exactly as if attempts were exhausted — rather than sending one
/// GET over the limit or discarding a response already in hand.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // sequential retry/budget driver; splitting would scatter budget/cancel state
pub(super) async fn fetch_with_retry(
    client: &reqwest::Client,
    url: &str,
    max_body_bytes: usize,
    scope: &Scope,
    auth: &FetchAuth,
    cancel: &tokio_util::sync::CancellationToken,
    budget: &GetBudget,
    first_reserved: bool,
) -> Result<FetchedPage> {
    // Canonicalize once with the WHATWG parser and fetch only that spelling:
    // the scope gate and the connector judge the same host.
    let Some(start) = Scope::canonical_url(url) else {
        return Err(WebrevError::Fetch(format!(
            "refusing non-HTTP(S) or credential-bearing URL {}",
            webrev_core::redact_url(url)
        )));
    };
    if !scope.allows(start.as_str()) {
        return Err(WebrevError::OutOfScope(webrev_core::redact_url(url)));
    }
    let mut attempt = 0;
    let mut rate_limited = false;
    // Outcome of the previous attempt, returned unchanged when the
    // budget refuses the next attempt's first GET.
    let mut last: Option<Result<FetchedPage>> = None;
    loop {
        attempt += 1;
        let reserved = attempt == 1 && first_reserved;
        let Some(fetched) = await_unless_cancelled(
            fetch_following_redirects(client, start.clone(), scope, auth, budget, reserved),
            cancel,
        )
        .await
        else {
            return Err(WebrevError::Cancelled);
        };
        let fetched = match fetched {
            RedirectFetch::BudgetExhausted => {
                return last.unwrap_or_else(|| {
                    Err(WebrevError::Fetch(format!(
                        "GET budget exhausted before fetching {}",
                        webrev_core::redact_url(url)
                    )))
                });
            }
            RedirectFetch::Response(resp, refused) => Ok((resp, refused)),
            RedirectFetch::Transport(e) => Err(e),
        };
        match fetched {
            Ok((resp, refused_destructive_redirect)) => {
                let (status, retry_after, content_type, headers, is_wasm) =
                    response_meta(&resp, url);
                let is_rate_limited =
                    status.as_u16() == 429 || status == reqwest::StatusCode::SERVICE_UNAVAILABLE;
                rate_limited |= is_rate_limited;
                let Some(read_outcome) =
                    await_unless_cancelled(read_bounded(resp, max_body_bytes), cancel).await
                else {
                    return Err(WebrevError::Cancelled);
                };
                match read_outcome {
                    Ok((raw, truncated)) => {
                        if truncated {
                            tracing::debug!(
                                url = %webrev_core::redact_url(url),
                                max_body_bytes,
                                "response body truncated at the crawl body cap"
                            );
                        }
                        let (body, bytes) = if is_wasm {
                            (String::new(), Some(raw))
                        } else {
                            (String::from_utf8_lossy(&raw).into_owned(), None)
                        };
                        let page = FetchedPage {
                            content_type,
                            headers,
                            body,
                            bytes,
                            rate_limited,
                            refused_destructive_redirect,
                        };
                        if (status.is_server_error() || is_rate_limited) && attempt < MAX_ATTEMPTS {
                            last = Some(Ok(page));
                            let wait = retry_after
                                .unwrap_or_else(|| Duration::from_millis(200 * u64::from(attempt)));
                            if !sleep_unless_cancelled(wait, cancel).await {
                                return Err(WebrevError::Cancelled);
                            }
                            continue;
                        }
                        return Ok(page);
                    }
                    Err(e) if attempt < MAX_ATTEMPTS => {
                        last = Some(Err(WebrevError::Fetch(format!(
                            "reading {}: {}",
                            webrev_core::redact_url(url),
                            e.without_url()
                        ))));
                        if !sleep_unless_cancelled(
                            Duration::from_millis(200 * u64::from(attempt)),
                            cancel,
                        )
                        .await
                        {
                            return Err(WebrevError::Cancelled);
                        }
                    }
                    Err(e) => {
                        return Err(WebrevError::Fetch(format!(
                            "reading {}: {}",
                            webrev_core::redact_url(url),
                            e.without_url()
                        )))
                    }
                }
            }
            Err(e) if attempt < MAX_ATTEMPTS => {
                last = Some(Err(WebrevError::Fetch(format!(
                    "requesting {}: {}",
                    webrev_core::redact_url(url),
                    e.without_url()
                ))));
                if !sleep_unless_cancelled(Duration::from_millis(200 * u64::from(attempt)), cancel)
                    .await
                {
                    return Err(WebrevError::Cancelled);
                }
            }
            Err(e) => {
                return Err(WebrevError::Fetch(format!(
                    "requesting {}: {}",
                    webrev_core::redact_url(url),
                    e.without_url()
                )))
            }
        }
    }
}

/// Outcome of one attempt's redirect chain.
enum RedirectFetch {
    /// Final response, plus the refusal message when a destructive
    /// redirect destination was not followed (the response is then
    /// the redirect itself).
    Response(reqwest::Response, Option<String>),
    /// The budget refused this attempt's first GET: nothing was sent.
    BudgetExhausted,
    Transport(reqwest::Error),
}

/// GET `start`, following at most [`MAX_REDIRECTS`] hops manually. Every hop
/// must canonicalize (HTTP(S), no userinfo), be in scope, and not look
/// state-changing under the same destructive policy that refuses crawl
/// links at enqueue (`crate::active::destructive_keyword`); otherwise the
/// redirect response itself is returned unfollowed (the previous
/// `attempt.stop()` behavior), with a refusal message for the
/// destructive case so the coverage hole is reported, not silent.
/// Auth headers are attached only when the hop's exact origin is a seeded
/// origin, so a redirect to a sibling subdomain or an `https`→`http`
/// downgrade carries no credentials — and a refused destructive hop is
/// never requested at all, credentials included.
///
/// Budget: the first GET spends the caller's reservation when
/// `first_reserved`, else acquires a unit (refusal = `BudgetExhausted`,
/// nothing sent). Each hop acquires its unit before committing to
/// follow; refusal returns the redirect response unfollowed, like the
/// out-of-scope case. Every send is therefore preceded by exactly one
/// acquired unit.
async fn fetch_following_redirects(
    client: &reqwest::Client,
    start: reqwest::Url,
    scope: &Scope,
    auth: &FetchAuth,
    budget: &GetBudget,
    first_reserved: bool,
) -> RedirectFetch {
    let mut current = start;
    // Whether the next send's budget unit is already acquired.
    let mut reserved = first_reserved;
    for hop in 0..=MAX_REDIRECTS {
        if !reserved && !budget.try_acquire() {
            // Only the first GET can be unreserved here (hops acquire
            // before looping), so nothing has been sent yet. Once
            // true, `reserved` stays true: each hop re-acquires
            // before the next send, so the flag never over-claims.
            return RedirectFetch::BudgetExhausted;
        }
        let mut request = client.get(current.clone());
        for (name, value) in auth.headers_for(current.as_str()) {
            // Validated in `build_client`; a header that cannot be built is
            // a configuration error surfaced there, never dropped here.
            if let (Ok(name), Ok(value)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(value),
            ) {
                request = request.header(name, value);
            }
        }
        let response = match request.send().await {
            Ok(response) => response,
            Err(e) => return RedirectFetch::Transport(e),
        };
        if !response.status().is_redirection() || hop == MAX_REDIRECTS {
            return RedirectFetch::Response(response, None);
        }
        let Some(location) = response
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
        else {
            return RedirectFetch::Response(response, None);
        };
        let Ok(next) = current.join(&location) else {
            return RedirectFetch::Response(response, None);
        };
        let Some(next) = Scope::canonical_url(next.as_str()) else {
            return RedirectFetch::Response(response, None);
        };
        if !scope.allows(next.as_str()) {
            return RedirectFetch::Response(response, None);
        }
        // A 302 to /logout is the crawl-link refusal one hop later:
        // following it would send the GET (auth included, same origin)
        // the enqueue guard exists to prevent.
        if let Some(word) = crate::active::destructive_keyword(next.as_str()) {
            let message = format!(
                "redirect refused: state-changing destination {} (keyword {word}); coverage incomplete",
                webrev_core::redact_url(next.as_str())
            );
            tracing::info!(url = %webrev_core::redact_url(next.as_str()), keyword = word, "redirect refused: looks state-changing");
            return RedirectFetch::Response(response, Some(message));
        }
        if !budget.try_acquire() {
            tracing::debug!(
                url = %webrev_core::redact_url(next.as_str()),
                "redirect not followed: GET budget exhausted"
            );
            return RedirectFetch::Response(response, None);
        }
        reserved = true;
        current = next;
    }
    unreachable!("the hop loop returns on its last iteration")
}

/// Sleep for `wait`, returning `false` when cancellation cut it short. A
/// `Retry-After` wait can be 30s; an interrupted crawl must not sit it out.
async fn sleep_unless_cancelled(
    wait: Duration,
    cancel: &tokio_util::sync::CancellationToken,
) -> bool {
    tokio::select! {
        () = cancel.cancelled() => false,
        () = tokio::time::sleep(wait) => true,
    }
}

/// How long an in-flight request may take to land after cancellation
/// before it is aborted. Preserves near-complete results for the partial
/// report without letting a stalled URL hold the crawl hostage: the hard
/// bound on cancellation latency is this grace, not the request timeout
/// or a `Retry-After` wait.
const CANCEL_GRACE: Duration = Duration::from_millis(500);

/// Await `fut`, but once `cancel` fires give it only [`CANCEL_GRACE`] more
/// before dropping it and returning `None`.
async fn await_unless_cancelled<F: std::future::Future>(
    fut: F,
    cancel: &tokio_util::sync::CancellationToken,
) -> Option<F::Output> {
    tokio::pin!(fut);
    tokio::select! {
        result = &mut fut => Some(result),
        () = cancel.cancelled() => {
            tokio::time::timeout(CANCEL_GRACE, &mut fut).await.ok()
        }
    }
}
