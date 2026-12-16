//! HTTP client setup, retries and Retry-After handling.
use reqwest::{
    header::{HeaderName, HeaderValue, CONTENT_TYPE, LOCATION},
    redirect::Policy,
};
use std::time::Duration;
use webrev_core::{
    auth_origin_allows, auth_origins_from_seeds, OpsecConfig, Result, Scope, WebrevError,
};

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

/// Returns `(content_type, response_headers, body, bytes, rate_limited)`.
/// `body` is always empty for a binary (wasm) response — the raw bytes live in
/// `bytes` instead, so a binary body is never lossily decoded to UTF-8.
/// `bytes` is `None` for ordinary text responses. `rate_limited` is set once
/// this URL ever drew a 429/503, even if a later attempt eventually
/// succeeded, so the caller can back off the whole crawl, not just retry this
/// one request. The body is bounded by `max_body_bytes`
/// (`OpsecConfig::max_body_bytes`); a text body past the cap is decoded from
/// only its first `max_body_bytes` bytes as UTF-8 with lossy replacement —
/// identical to `Response::text()`'s own fallback decoding whenever the
/// response declares no explicit non-UTF-8 charset, which is the common case
/// for the HTML/JS this scanner extracts from.
#[allow(clippy::too_many_lines)] // sequential driver; splitting would scatter budget/cancel state
pub(super) async fn fetch_with_retry(
    client: &reqwest::Client,
    url: &str,
    max_body_bytes: usize,
    scope: &Scope,
    auth: &FetchAuth,
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<(String, Vec<(String, String)>, String, Option<Vec<u8>>, bool)> {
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
    loop {
        attempt += 1;
        let Some(fetched) = await_unless_cancelled(
            fetch_following_redirects(client, start.clone(), scope, auth),
            cancel,
        )
        .await
        else {
            return Err(WebrevError::Cancelled);
        };
        match fetched {
            Ok(resp) => {
                let status = resp.status();
                let is_rate_limited =
                    status.as_u16() == 429 || status == reqwest::StatusCode::SERVICE_UNAVAILABLE;
                rate_limited |= is_rate_limited;
                let retry_after = parse_retry_after(&resp);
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
                        if (status.is_server_error() || is_rate_limited) && attempt < MAX_ATTEMPTS {
                            let wait = retry_after
                                .unwrap_or_else(|| Duration::from_millis(200 * u64::from(attempt)));
                            if !sleep_unless_cancelled(wait, cancel).await {
                                return Err(WebrevError::Cancelled);
                            }
                            continue;
                        }
                        return Ok((content_type, headers, body, bytes, rate_limited));
                    }
                    Err(e) if attempt < MAX_ATTEMPTS => {
                        if !sleep_unless_cancelled(
                            Duration::from_millis(200 * u64::from(attempt)),
                            cancel,
                        )
                        .await
                        {
                            return Err(WebrevError::Cancelled);
                        }
                        let _ = e;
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
                if !sleep_unless_cancelled(Duration::from_millis(200 * u64::from(attempt)), cancel)
                    .await
                {
                    return Err(WebrevError::Cancelled);
                }
                let _ = e;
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

/// GET `start`, following at most [`MAX_REDIRECTS`] hops manually. Every hop
/// must canonicalize (HTTP(S), no userinfo) and be in scope, otherwise the
/// redirect response itself is returned unfollowed (the previous
/// `attempt.stop()` behavior). Auth headers are attached only when the
/// hop's exact origin is a seeded origin, so a redirect to a sibling
/// subdomain or an `https`→`http` downgrade carries no credentials.
async fn fetch_following_redirects(
    client: &reqwest::Client,
    start: reqwest::Url,
    scope: &Scope,
    auth: &FetchAuth,
) -> std::result::Result<reqwest::Response, reqwest::Error> {
    let mut current = start;
    for hop in 0..=MAX_REDIRECTS {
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
        let response = request.send().await?;
        if !response.status().is_redirection() || hop == MAX_REDIRECTS {
            return Ok(response);
        }
        let Some(location) = response
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
        else {
            return Ok(response);
        };
        let Ok(next) = current.join(&location) else {
            return Ok(response);
        };
        let Some(next) = Scope::canonical_url(next.as_str()) else {
            return Ok(response);
        };
        if !scope.allows(next.as_str()) {
            return Ok(response);
        }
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
