//! One scope gate, request budget, cancellation and body bound for every probe.
mod excerpt;
#[cfg(test)]
mod tests;

use super::client::{apply_headers, build_probe_client};
use crate::stages::pacing_delay;
#[cfg(test)]
use excerpt::MIN_PROTECTED_RUN;
use excerpt::{safe_char_prefix, EXCERPT_LIMIT};
use std::collections::BTreeMap;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Mutex,
};
use std::time::Instant;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use webrev_core::{
    auth_origin_allows, ActiveCoverage, AuthConfig, OpsecConfig, ResponseObservation, Result, Scope,
};

pub(super) struct ProbeClient<'a> {
    client: reqwest::Client,
    opsec: &'a OpsecConfig,
    scope: &'a Scope,
    cancel: CancellationToken,
    coverage: Mutex<ActiveCoverage>,
    last_recorded: Mutex<(usize, usize, usize, usize, usize, usize)>,
    reserved_requests: AtomicUsize,
    /// Bounds simultaneous wire requests to `opsec.max_concurrency`
    /// (PERF-5: the active scan used to ignore it and run serially).
    concurrency: Semaphore,
    /// Global pacing gate: the next request may not *start* before this
    /// instant. The opsec delay is a rate limit on request starts across
    /// the whole scan — parallelism overlaps response latency with the
    /// pacing interval instead of paying the delay serially per request,
    /// and never multiplies the configured rate.
    next_start: Mutex<Instant>,
    /// Per-check wire counters, attributed via [`CURRENT_CHECK`] so
    /// parallel checks cannot pollute each other's coverage (the old
    /// global-delta attribution only worked serially).
    check_stats: Mutex<BTreeMap<(&'static str, u64), CheckStats>>,
    next_check_id: AtomicUsize,
}

#[derive(Default, Clone, Copy)]
struct CheckStats {
    inconclusive: usize,
    sent: usize,
    responses: usize,
    refused: usize,
    errors: usize,
    oversized: usize,
    scope_refused: usize,
}

tokio::task_local! {
    /// Name of the check currently running on this task, for coverage
    /// attribution. Set by [`ProbeClient::recorded`].
    static CURRENT_CHECK: (&'static str, u64);
}

pub(super) struct ProbeResponse {
    pub url: String,
    pub method: &'static str,
    pub status: reqwest::StatusCode,
    pub headers: reqwest::header::HeaderMap,
    pub bytes: Vec<u8>,
    pub authenticated: bool,
}

impl ProbeResponse {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }

    pub fn content_type(&self) -> String {
        self.headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase()
    }

    pub fn observation(&self, role: &str, excerpt: &str) -> ResponseObservation {
        ResponseObservation {
            role: role.into(),
            method: self.method.into(),
            url: self.url.clone(),
            status: self.status.as_u16(),
            authenticated: self.authenticated,
            content_type: self.content_type(),
            body_bytes: self.bytes.len(),
            // Stored raw: the excerpt is the proof of the probe. Masking happens
            // on export (`--redact`), which scrubs the whole excerpt. The cut
            // point is chosen so it never splits a token-shaped run (see
            // `safe_char_cut`): `--redact`'s patterns match a secret by its
            // whole shape (a JWT's three dot-separated parts, a 16+ char
            // high-entropy run, ...) and a value sliced in half can fall
            // outside every pattern, letting a live credential fragment (or a
            // JWT's readable claims) through unmasked.
            excerpt: safe_char_prefix(excerpt, EXCERPT_LIMIT),
            body: String::new(),
            body_truncated: false,
        }
    }
}

impl<'a> ProbeClient<'a> {
    pub fn new(
        opsec: &'a OpsecConfig,
        scope: &'a Scope,
        cancel: CancellationToken,
    ) -> Result<Self> {
        Ok(Self {
            client: build_probe_client(opsec, scope)?,
            opsec,
            scope,
            cancel,
            coverage: Mutex::new(ActiveCoverage {
                request_limit: opsec.active.max_requests,
                ..ActiveCoverage::default()
            }),
            last_recorded: Mutex::new((0, 0, 0, 0, 0, 0)),
            reserved_requests: AtomicUsize::new(0),
            concurrency: Semaphore::new(opsec.max_concurrency.max(1)),
            next_start: Mutex::new(Instant::now()),
            check_stats: Mutex::new(BTreeMap::new()),
            next_check_id: AtomicUsize::new(0),
        })
    }

    pub fn update(&self, update: impl FnOnce(&mut ActiveCoverage)) {
        update(&mut self.coverage.lock().expect("coverage lock"));
    }

    pub fn coverage(&self) -> ActiveCoverage {
        let mut coverage = self.coverage.lock().expect("coverage lock").clone();
        coverage.cancelled = self.cancel.is_cancelled();
        coverage
    }

    pub fn stopped(&self) -> bool {
        self.cancel.is_cancelled() || self.coverage().budget_exhausted
    }

    /// Run one check with coverage attribution, then record it. Parallel
    /// checks each carry their own name in task-local storage, so their
    /// wire counters stay separate.
    pub async fn recorded<T>(
        &self,
        name: &'static str,
        check: impl std::future::Future<Output = T>,
        findings: impl FnOnce(&T) -> usize,
    ) -> T {
        let id = self.next_check_id.fetch_add(1, Ordering::SeqCst) as u64;
        let result = CURRENT_CHECK.scope((name, id), check).await;
        self.record_check_inner(name, Some(id), findings(&result));
        result
    }

    fn bump(&self, update: impl FnOnce(&mut CheckStats)) {
        let _ = CURRENT_CHECK.try_with(|key| {
            let mut stats = self.check_stats.lock().expect("check stats lock");
            update(stats.entry(*key).or_default());
        });
    }

    fn current_check_errors(&self) -> Option<usize> {
        CURRENT_CHECK
            .try_with(|key| {
                self.check_stats
                    .lock()
                    .expect("check stats lock")
                    .get(key)
                    .map_or(0, |stats| stats.errors)
            })
            .ok()
    }

    #[cfg(test)]
    pub fn record_check(&self, name: &'static str, findings: usize) {
        self.record_check_inner(name, None, findings);
    }

    fn record_check_inner(&self, name: &'static str, id: Option<u64>, findings: usize) {
        // Per-invocation counters when the check ran under `recorded`
        // (parallel checks with the same name stay separate); the
        // legacy global delta otherwise.
        let attributed = id.and_then(|id| {
            self.check_stats
                .lock()
                .expect("check stats lock")
                .remove(&(name, id))
        });
        let mut last = self.last_recorded.lock().expect("check counters lock");
        self.update(|c| {
            let now = (
                c.requests,
                c.responses,
                c.refused_responses,
                c.transport_errors,
                c.oversized_responses,
                c.out_of_scope,
            );
            let (sent, responses, refused, errors, oversized, scope_refused, inconclusive) =
                if let Some(stats) = attributed {
                    (
                        stats.sent,
                        stats.responses,
                        stats.refused,
                        stats.errors,
                        stats.oversized,
                        stats.scope_refused,
                        stats.inconclusive,
                    )
                } else {
                    (
                        now.0.saturating_sub(last.0),
                        now.1.saturating_sub(last.1),
                        now.2.saturating_sub(last.2),
                        now.3.saturating_sub(last.3),
                        now.4.saturating_sub(last.4),
                        now.5.saturating_sub(last.5),
                        usize::MAX,
                    )
                };
            let check = c.checks.entry(name.into()).or_default();
            check.attempted += 1;
            if sent == 0 {
                check.not_executed += 1;
            } else {
                check.executed += 1;
            }
            check.refused += usize::from(refused > 0);
            check.scope_refused += usize::from(scope_refused > 0);
            check.errors += usize::from(errors > 0 || oversized > 0);
            if findings == 0
                && responses > 0
                && refused == 0
                && scope_refused == 0
                && errors == 0
                && oversized == 0
                && inconclusive == 0
            {
                check.negative += 1;
            }
            check.findings += findings;
            *last = now;
        });
    }

    pub fn not_selected(&self, name: &str) {
        self.update(|c| c.checks.entry(name.into()).or_default().not_selected += 1);
    }

    /// A URL that looks state-changing was refused before any request. This is
    /// recorded as a refused, inconclusive `destructive_url_guard` check, so the
    /// coverage record can never read as complete or clean.
    pub fn refuse_destructive(&self) {
        self.update(|c| {
            let check = c.checks.entry("destructive_url_guard".into()).or_default();
            check.attempted += 1;
            check.not_executed += 1;
            check.refused += 1;
            check.inconclusive += 1;
        });
    }

    pub fn inconclusive(&self, name: &str) {
        let _ = CURRENT_CHECK.try_with(|key| {
            if key.0 == name {
                self.check_stats
                    .lock()
                    .expect("check stats lock")
                    .entry(*key)
                    .or_default()
                    .inconclusive += 1;
            }
        });
        self.update(|c| c.checks.entry(name.into()).or_default().inconclusive += 1);
    }

    /// Mission credentials for `url`, or `None`: `auth=false` (anonymous
    /// control) omits every mission header, and even with `auth=true` the
    /// headers ride only to an exact seeded origin — never to a sibling
    /// subdomain, another port, or an `https`→`http` downgrade inside scope.
    fn mission_headers(&self, url: &str, auth: bool) -> Option<Vec<(String, String)>> {
        (auth && auth_origin_allows(&self.opsec.auth_origins, url))
            .then(|| self.opsec.auth.effective_headers())
    }

    /// No redirects, retries, cookie jar or ambient credentials. `auth=false`
    /// omits every mission header; URL query material is still part of the URL.
    pub async fn get(&self, url: &str, auth: bool, origin: Option<&str>) -> Option<ProbeResponse> {
        let headers = self.mission_headers(url, auth);
        self.with_retry(url, headers.as_deref(), origin, None, None)
            .await
    }

    /// Send a bounded GET under an explicitly supplied account (BOLA: the
    /// account material exists to replay captured requests to their captured
    /// origins, gated by the explicit scope the CLI authorized). The same
    /// scope, DNS pinning, request budget and redirect policy apply.
    pub async fn get_as(&self, url: &str, account: &AuthConfig) -> Option<ProbeResponse> {
        let headers = account.effective_headers();
        self.with_retry(url, Some(&headers), None, None, None).await
    }

    /// Send a single fixed, literal JSON POST body — the sole POST exception
    /// in an otherwise GET-only probe client (see `docs/security.md`, "Probe
    /// behavior"). `body` is typed `&'static str` on purpose: only a
    /// compile-time constant can be passed, never a runtime value built from
    /// a response or URL, so this can never become an arbitrary-body POST.
    /// Its only caller sends the standard, read-only GraphQL introspection
    /// query.
    pub async fn post_literal(
        &self,
        url: &str,
        auth: bool,
        body: &'static str,
    ) -> Option<ProbeResponse> {
        let headers = self.mission_headers(url, auth);
        self.with_retry(url, headers.as_deref(), None, Some(body), None)
            .await
    }

    /// Like [`Self::post_literal`], with a fixed `Accept` header added. The
    /// MCP Streamable HTTP transport requires `Accept: application/json,
    /// text/event-stream` and many servers answer 406 without it; `accept`
    /// is `&'static str` for the same reason `body` is — only a compile-time
    /// constant can ever be sent, never a runtime-built header value.
    pub async fn post_literal_with_accept(
        &self,
        url: &str,
        auth: bool,
        body: &'static str,
        accept: &'static str,
    ) -> Option<ProbeResponse> {
        let headers = self.mission_headers(url, auth);
        self.with_retry(url, headers.as_deref(), None, Some(body), Some(accept))
            .await
    }

    async fn with_retry(
        &self,
        url: &str,
        headers: Option<&[(String, String)]>,
        origin: Option<&str>,
        post_body: Option<&'static str>,
        accept: Option<&'static str>,
    ) -> Option<ProbeResponse> {
        // Retry only on *this* check's transport failure: under
        // parallelism another check's error must not trigger our retry.
        let failures = self
            .current_check_errors()
            .unwrap_or_else(|| self.coverage().transport_errors);
        let response = self
            .send_once(url, headers, origin, post_body, accept)
            .await;
        let failures_now = self
            .current_check_errors()
            .unwrap_or_else(|| self.coverage().transport_errors);
        // One explicitly counted retry for a transport failure. This goes
        // through the same budget, delay and cancellation gates; hidden
        // HTTP-client retries remain disabled. Failures stay in coverage.
        if response.is_none() && failures_now > failures && !self.stopped() {
            return self
                .send_once(url, headers, origin, post_body, accept)
                .await;
        }
        response
    }

    /// Build the GET/POST request (method chosen by `post_body`), with the
    /// rotated User-Agent, auth headers and spoofed `Origin` applied.
    fn build_request(
        &self,
        url: &str,
        index: usize,
        headers: Option<&[(String, String)]>,
        origin: Option<&str>,
        post_body: Option<&'static str>,
        accept: Option<&'static str>,
    ) -> Option<reqwest::RequestBuilder> {
        let mut request = match post_body {
            Some(body) => self
                .client
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body),
            None => self.client.get(url),
        };
        if let Some(ua) = self
            .opsec
            .rotation
            .user_agent_for(u32::try_from(index).unwrap_or(u32::MAX))
        {
            request = request.header("User-Agent", ua);
        }
        if let Some(headers) = headers {
            request = apply_headers(request, headers);
        }
        if let Some(origin) = origin {
            let mut origin_headers = reqwest::header::HeaderMap::new();
            origin_headers.insert(reqwest::header::ORIGIN, origin.parse().ok()?);
            request = request.headers(origin_headers);
        }
        if let Some(accept) = accept {
            request = request.header(reqwest::header::ACCEPT, accept);
        }
        Some(request)
    }

    async fn send_once(
        &self,
        url: &str,
        headers: Option<&[(String, String)]>,
        origin: Option<&str>,
        post_body: Option<&'static str>,
        accept: Option<&'static str>,
    ) -> Option<ProbeResponse> {
        let parsed = reqwest::Url::parse(url).ok()?;
        if !matches!(parsed.scheme(), "http" | "https")
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || !self.scope.allows(url)
        {
            self.update(|c| c.out_of_scope += 1);
            self.bump(|stats| stats.scope_refused += 1);
            return None;
        }
        if self.stopped() {
            return None;
        }
        // Reserve a slot before the delay await. Concurrent endpoint probes
        // must not all pass a check-then-increment budget gate together.
        // `try_update` is stable only since 1.95; MSRV is 1.89.
        #[allow(deprecated)]
        let reservation =
            self.reserved_requests
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |reserved| {
                    (reserved < self.opsec.active.max_requests).then_some(reserved + 1)
                });
        let Ok(reservation) = reservation else {
            self.update(|c| c.budget_exhausted = true);
            return None;
        };
        // Concurrency bound first, then the global pacing gate: at most
        // `max_concurrency` requests on the wire, starts spaced by the
        // sampled opsec delay across the whole scan.
        let _permit = tokio::select! {
            () = self.cancel.cancelled() => return None,
            permit = self.concurrency.acquire() => match permit {
                Ok(permit) => permit,
                Err(_) => return None,
            },
        };
        let start_at = {
            let mut next = self.next_start.lock().expect("pacing lock");
            let start = (*next).max(Instant::now());
            *next = start + pacing_delay(self.opsec, 0);
            start
        };
        tokio::select! {
            () = self.cancel.cancelled() => return None,
            () = tokio::time::sleep_until(start_at.into()) => {}
        }
        let method: &'static str = if post_body.is_some() { "POST" } else { "GET" };
        let request = self.build_request(url, reservation, headers, origin, post_body, accept)?;
        self.update(|c| c.requests += 1);
        self.bump(|stats| stats.sent += 1);
        let response = tokio::select! {
            () = self.cancel.cancelled() => return None,
            result = request.send() => result,
        };
        let mut response = match response {
            Ok(response) => response,
            Err(error) => {
                let out_of_scope = error.to_string().contains("outside the configured scope");
                if out_of_scope {
                    self.bump(|stats| stats.scope_refused += 1);
                } else {
                    self.bump(|stats| stats.errors += 1);
                }
                // reqwest errors embed the full URL; log a redacted one.
                tracing::debug!(url = %webrev_core::redact_url(url), error = %error.without_url(), "active probe request failed");
                // The resolver deliberately returns PermissionDenied when all
                // DNS answers fall outside the configured IP/CIDR scope. Keep
                // that authorization refusal distinct from a network failure.
                if out_of_scope {
                    self.update(|c| c.out_of_scope += 1);
                } else {
                    self.update(|c| c.transport_errors += 1);
                }
                return None;
            }
        };
        let refused = matches!(response.status().as_u16(), 401 | 403 | 429);
        self.update(|c| {
            c.responses += 1;
            if refused {
                c.refused_responses += 1;
            }
        });
        self.bump(|stats| {
            stats.responses += 1;
            if refused {
                stats.refused += 1;
            }
        });
        let status = response.status();
        let response_headers = response.headers().clone();
        let bytes = self.read_bounded_body(&mut response).await?;
        Some(ProbeResponse {
            url: url.into(),
            method,
            status,
            headers: response_headers,
            bytes,
            authenticated: headers.is_some_and(|headers| !headers.is_empty()),
        })
    }

    /// Drain a response body, bounded by `max_body_bytes` and cancellation.
    async fn read_bounded_body(&self, response: &mut reqwest::Response) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        loop {
            let chunk = tokio::select! {
                () = self.cancel.cancelled() => return None,
                chunk = response.chunk() => chunk,
            };
            match chunk {
                Ok(Some(chunk)) => {
                    if bytes.len().saturating_add(chunk.len()) > self.opsec.active.max_body_bytes {
                        self.update(|c| c.oversized_responses += 1);
                        self.bump(|stats| stats.oversized += 1);
                        return None;
                    }
                    bytes.extend_from_slice(&chunk);
                }
                Ok(None) => return Some(bytes),
                Err(_) => {
                    self.update(|c| c.transport_errors += 1);
                    self.bump(|stats| stats.errors += 1);
                    return None;
                }
            }
        }
    }
}
