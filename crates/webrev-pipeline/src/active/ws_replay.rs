//! Replay and bounded mutation of captured WebSocket frames.
//!
//! `webrev-browser` only *observes* WebSocket traffic during a dynamic scan
//! (see `crates/webrev-browser/src/dynamic.rs`); this module is the active
//! probe that resends a captured frame, under the same guardrails as every
//! other check in `active/`:
//!
//! - Scope fail-closed: the socket URL is checked against [`Scope::allows`]
//!   *and* every resolved address against [`Scope::allows_resolved_ip`]
//!   before a TCP connection is opened, the same two-step gate the HTTP
//!   probes get from the pinned DNS resolver in `crate::dns` (this module
//!   cannot reuse that resolver directly: it is wired into `reqwest`, not a
//!   raw socket, so the check is duplicated here at the `TcpStream::connect`
//!   boundary instead).
//! - Non-destructive by default: a frame whose payload *looks* like a
//!   state-changing action (see [`destructive_frame_keyword`]) is refused,
//!   never sent, mirroring `destructive_keyword` for HTTP URLs.
//! - Bounded: at most [`MAX_WS_REPLAY_FRAMES`] frames are replayed per run.
//! - Every attempt produces a result (`FindingKind::WebSocketReplay` for the
//!   executed probe's own proof, `FindingKind::Idor` only for an actual
//!   cross-account signal) plus `ActiveCoverage`, never a bare "it worked".
//!
//! What this does **not** do (left for a future session, not silently
//! dropped): inject XSS/SQLi payloads into frame fields and look for
//! execution/error signals. A WebSocket frame has no DOM or SQL error
//! channel to observe from a raw client socket the way an HTTP response
//! does, and building that detection well (and testing it honestly) is a
//! separate piece of work from replay/mutation plumbing. The `mutation`
//! field here is a generic literal substring substitution, usable for an
//! IDOR-style identifier swap; a caller who substitutes an XSS/SQLi string
//! gets whatever the server echoes back as a response frame, with no attempt
//! to interpret it as a vulnerability signal.

use super::{
    bola_diff::{body_excerpt, comparison},
    client::idor_finding,
    evidence::attach,
};
use futures::{SinkExt, StreamExt};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_tungstenite::{
    client_async_tls_with_config,
    tungstenite::{client::ClientRequestBuilder, protocol::Message},
    MaybeTlsStream, WebSocketStream,
};
use tokio_util::sync::CancellationToken;
use webrev_core::{
    AuthConfig, Confidence, Finding, FindingKind, FindingStatus, OpsecConfig, Provenance,
    ResponseObservation, Result, Scope, SessionId, Source, WebrevError,
};

mod frames;
pub use frames::{
    destructive_frame_keyword, ws_frame_candidates, WsDirection, WsFrameCandidate, WsMutation,
};

/// Hard cap on live connections opened by one `run_ws_replay_scan` call.
/// The budget counts *connections*, shared across both accounts: a
/// cross-account comparison spends two units, so `account_b` can never
/// double the traffic the operator budgeted for.
/// Deliberately far below `MAX_WS_FRAMES` (the passive capture bound in
/// `webrev-browser`): every replay is a live connection attempt against the
/// target, not a passive observation, so the budget is conservative.
pub const MAX_WS_REPLAY_FRAMES: usize = 10;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long to wait for a response after sending, once connected.
const RESPONSE_WINDOW: Duration = Duration::from_secs(3);
const MAX_RESPONSE_FRAMES: usize = 5;
/// Largest frame payload replayed. Real captures are bounded to 500
/// chars and truncated captures are refused; this stops a forged or
/// hand-edited report from making replay clone/send an unbounded frame.
const MAX_WS_REPLAY_PAYLOAD_BYTES: usize = 64 * 1024;
/// Largest response body kept per observation, in characters. Mirrors the
/// bound `transport::EXCERPT_LIMIT`/`bola_diff::BODY_LIMIT` use for HTTP
/// probes, so a WebSocket response proof is capped the same way.
const MAX_RESPONSE_CHARS: usize = 4096;

/// Outcome of attempting one frame (replay or mutation).
enum Attempt {
    /// Connected, sent, and collected whatever response frames arrived
    /// within the window (possibly none).
    Executed {
        sent_payload: String,
        response: Vec<String>,
    },
    /// Refused before connecting: out of scope, wrong scheme, truncated
    /// capture, or a destructive-looking payload.
    Refused(&'static str),
    /// Connection, handshake or send failed.
    Error(String),
}

/// Minimal per-run counters, mirroring `transport::ProbeClient`'s shape
/// closely enough to reuse `super::coverage_finding`, without pulling in its
/// HTTP-only `reqwest::Client`.
#[derive(Default)]
struct WsTracker {
    coverage: webrev_core::ActiveCoverage,
}

impl WsTracker {
    fn new(request_limit: usize) -> Self {
        Self {
            coverage: webrev_core::ActiveCoverage {
                request_limit,
                ..webrev_core::ActiveCoverage::default()
            },
        }
    }

    fn check(&mut self) -> &mut webrev_core::CheckCoverage {
        self.coverage.checks.entry("ws_replay".into()).or_default()
    }

    fn record(&mut self, attempt: &Attempt) {
        let check = self.check();
        check.attempted += 1;
        match attempt {
            Attempt::Executed { .. } => {
                self.coverage.requests += 1;
                self.coverage.responses += 1;
                self.check().executed += 1;
            }
            Attempt::Refused(reason) => {
                self.check().not_executed += 1;
                self.check().refused += 1;
                if *reason == "scope" {
                    self.coverage.out_of_scope += 1;
                    self.check().scope_refused += 1;
                }
                self.check().inconclusive += 1;
            }
            Attempt::Error(message) => {
                tracing::debug!(error = %message, "ws_replay: probe error");
                self.coverage.requests += 1;
                self.coverage.transport_errors += 1;
                self.check().not_executed += 1;
                self.check().errors += 1;
            }
        }
    }

    fn mark_finding(&mut self) {
        self.check().findings += 1;
    }

    fn mark_inconclusive(&mut self) {
        self.check().inconclusive += 1;
    }
}

/// Replay (optionally mutated) up to [`MAX_WS_REPLAY_FRAMES`] captured `Sent`
/// frames under `account_a`. When `account_b` is supplied, the *same*
/// (possibly mutated) payload is also sent under `account_b`; an
/// identical, successful-looking response is reported as a cross-account
/// `Idor` signal with a field diff, the same proof shape `bola.rs` produces
/// for HTTP. Without `account_b`, each executed replay produces a
/// `WebSocketReplay` finding carrying the observed response as reproducibility
/// proof — never a vulnerability claim by itself.
///
/// Returns a signal/proof finding per candidate that fired or executed,
/// plus one `ScanCoverage` finding, same contract as `run_active_scan` and
/// `run_bola_scan`: an incomplete or all-refused run is never silently
/// read as "nothing found".
#[allow(clippy::too_many_arguments)] // a focused entry point; grouping would add noise
#[allow(clippy::too_many_lines)] // sequential driver; splitting would scatter budget/cancel state
pub async fn run_ws_replay_scan(
    opsec: &OpsecConfig,
    scope: &Scope,
    session: SessionId,
    account_a: &AuthConfig,
    account_b: Option<&AuthConfig>,
    candidates: &[WsFrameCandidate],
    mutation: Option<&WsMutation>,
    cancel: CancellationToken,
) -> Result<Vec<Finding>> {
    account_a.validate()?;
    if let Some(account_b) = account_b {
        account_b.validate()?;
    }
    if opsec.egress.proxy.is_some() {
        // tokio-tungstenite's handshake runs over the raw TCP stream this
        // module connects itself (see `connect_in_scope`); it does not speak
        // HTTP CONNECT or any other proxy protocol. Rather than silently
        // connect direct while the operator believes traffic is proxied,
        // refuse outright. Known limitation, not a TODO for this session.
        return Err(WebrevError::Config(
            "ws_replay does not support the configured egress proxy; it would connect directly, \
             bypassing it. Run without --proxy to use ws_replay, or use Burp/websocat for \
             proxied WebSocket replay."
                .into(),
        ));
    }
    if !opsec.egress.allow_direct {
        return Err(WebrevError::Config(
            "egress policy forbids direct connections and ws_replay cannot use a proxy".into(),
        ));
    }
    let max_connections = MAX_WS_REPLAY_FRAMES.min(opsec.active.max_requests);
    let mut tracker = WsTracker::new(max_connections);
    let mut findings = Vec::new();
    let eligible: Vec<_> = candidates
        .iter()
        .filter(|c| c.direction == WsDirection::Sent)
        .collect();
    // Live connections actually opened (executed or transport-error
    // attempts). Refusals never connect and do not spend budget. A
    // cross-account candidate reserves both connections up front, so the
    // second account is never an unbudgeted extra.
    let mut connections_used = 0usize;
    let mut processed_candidates = 0usize;
    for candidate in &eligible {
        if cancel.is_cancelled() {
            tracker.coverage.cancelled = true;
            break;
        }
        let needed = if account_b.is_some() { 2 } else { 1 };
        if connections_used + needed > max_connections {
            tracker.coverage.target_limit_reached = true;
            break;
        }
        processed_candidates += 1;
        let sent_payload = if candidate.payload.len() > MAX_WS_REPLAY_PAYLOAD_BYTES {
            String::new()
        } else {
            mutation.map_or_else(
                || candidate.payload.clone(),
                |mutation| mutation.apply(&candidate.payload),
            )
        };
        let attempt = attempt_frame(scope, candidate, &sent_payload, account_a, &cancel).await;
        if !matches!(attempt, Attempt::Refused(_)) {
            connections_used += 1;
        }
        tracker.record(&attempt);
        let Attempt::Executed {
            sent_payload,
            response,
        } = attempt
        else {
            continue;
        };
        let own_a = response.join("\n");
        if let Some(account_b) = account_b {
            let cross = attempt_frame_as(
                scope,
                &candidate.socket_url,
                &sent_payload,
                account_b,
                &cancel,
            )
            .await;
            connections_used += 1;
            tracker.coverage.requests += 1;
            let Ok(cross_response) = cross else {
                tracker.coverage.transport_errors += 1;
                tracker.mark_inconclusive();
                continue;
            };
            tracker.coverage.responses += 1;
            let own_b = cross_response.join("\n");
            if let Some(found) = cross_account_signal(
                session,
                &candidate.socket_url,
                &own_a,
                &own_b,
                account_a,
                account_b,
            ) {
                tracker.mark_finding();
                findings.push(found);
            } else {
                tracker.mark_inconclusive();
            }
        } else if !own_a.is_empty() || !response.is_empty() {
            tracker.mark_finding();
            findings.push(replay_finding(
                session,
                &candidate.socket_url,
                &sent_payload,
                &response,
            ));
        } else {
            tracker.mark_inconclusive();
        }
    }
    if processed_candidates < eligible.len() && !tracker.coverage.cancelled {
        tracker.coverage.target_limit_reached = true;
    }
    debug_assert!(connections_used <= max_connections);
    tracker.coverage.cancelled = tracker.coverage.cancelled || cancel.is_cancelled();
    findings.push(super::coverage_finding(session, tracker.coverage));
    Ok(findings)
}

async fn attempt_frame(
    scope: &Scope,
    candidate: &WsFrameCandidate,
    sent_payload: &str,
    account: &AuthConfig,
    cancel: &CancellationToken,
) -> Attempt {
    if candidate.truncated {
        return Attempt::Refused("truncated_capture");
    }
    if candidate.payload.len() > MAX_WS_REPLAY_PAYLOAD_BYTES
        || sent_payload.len() > MAX_WS_REPLAY_PAYLOAD_BYTES
    {
        return Attempt::Refused("oversized_capture");
    }
    if sent_payload.contains("[REDACTED]") || candidate.socket_url.contains("[REDACTED]") {
        // A masked report frame is not the frame that was captured;
        // resending it would send the mask itself to the target.
        return Attempt::Refused("redacted_capture");
    }
    if let Some(keyword) = destructive_frame_keyword(sent_payload) {
        tracing::debug!(keyword, "ws_replay: refusing destructive-looking frame");
        return Attempt::Refused("destructive");
    }
    if !is_ws_url(&candidate.socket_url) {
        return Attempt::Refused("scheme");
    }
    if !scope.allows(&candidate.socket_url) {
        return Attempt::Refused("scope");
    }
    match attempt_frame_as(scope, &candidate.socket_url, sent_payload, account, cancel).await {
        Ok(response) => Attempt::Executed {
            sent_payload: sent_payload.to_owned(),
            response,
        },
        Err(error) => Attempt::Error(error),
    }
}

fn is_ws_url(url: &str) -> bool {
    // Canonical form only: userinfo-bearing socket URLs are refused, so a
    // forged report cannot smuggle credentials or a confused authority.
    Scope::canonical_url(url).is_some_and(|parsed| matches!(parsed.scheme(), "ws" | "wss"))
}

/// Connect, send one frame under `account`, collect response frames for
/// [`RESPONSE_WINDOW`], then close. No scope or destructive-content check
/// here: the caller (`attempt_frame`, or the cross-account branch in
/// `run_ws_replay_scan`, which reuses an already-checked socket URL and
/// payload) is responsible for that.
async fn attempt_frame_as(
    scope: &Scope,
    socket_url: &str,
    payload: &str,
    account: &AuthConfig,
    cancel: &CancellationToken,
) -> std::result::Result<Vec<String>, String> {
    let headers = account.effective_headers();
    let mut stream = tokio::select! {
        () = cancel.cancelled() => return Err("cancelled".into()),
        result = connect_in_scope(scope, socket_url, &headers) => result?,
    };
    tokio::select! {
        () = cancel.cancelled() => return Err("cancelled".into()),
        sent = tokio::time::timeout(
            CONNECT_TIMEOUT,
            stream.send(Message::Text(payload.to_owned().into())),
        ) => sent
            .map_err(|_| "send timed out".to_owned())?
            .map_err(|e| e.to_string())?,
    }
    let responses = collect_responses(&mut stream, RESPONSE_WINDOW, cancel).await?;
    let _ = tokio::time::timeout(Duration::from_secs(1), stream.close(None)).await;
    Ok(responses)
}

/// Collect response frames until [`MAX_RESPONSE_FRAMES`], close, or the
/// absolute `window` deadline — whichever comes first. The deadline is
/// computed once: server pings or a drip of frames must not re-arm the
/// window and hold the probe open indefinitely.
async fn collect_responses<S, E>(
    stream: &mut S,
    window: Duration,
    cancel: &CancellationToken,
) -> std::result::Result<Vec<String>, String>
where
    S: futures::Stream<Item = std::result::Result<Message, E>> + Unpin,
    E: std::fmt::Display,
{
    let deadline = tokio::time::Instant::now() + window;
    let mut responses = Vec::new();
    while responses.len() < MAX_RESPONSE_FRAMES {
        let next = tokio::select! {
            () = cancel.cancelled() => break,
            () = tokio::time::sleep_until(deadline) => break,
            message = stream.next() => message,
        };
        match next {
            Some(Ok(Message::Text(text))) => responses.push(bounded(text.as_str())),
            Some(Ok(Message::Binary(bytes))) => {
                responses.push(bounded(&String::from_utf8_lossy(&bytes)));
            }
            Some(Ok(Message::Close(_))) | None => break,
            Some(Ok(_)) => {}
            Some(Err(error)) => return Err(error.to_string()),
        }
    }
    Ok(responses)
}

fn bounded(text: &str) -> String {
    if text.chars().count() <= MAX_RESPONSE_CHARS {
        text.to_owned()
    } else {
        text.chars().take(MAX_RESPONSE_CHARS).collect::<String>() + "…"
    }
}

/// Resolve `socket_url`'s host, keep only addresses the scope authorizes
/// (fail-closed: an empty result after filtering is a refusal, not a
/// fallback to the first DNS answer), connect, and perform the WebSocket
/// handshake. TLS (for `wss://`) is negotiated on top of the already
/// scope-checked TCP stream by `client_async_tls_with_config`, so the TLS
/// layer never sees an out-of-scope address either.
async fn connect_in_scope(
    scope: &Scope,
    url_str: &str,
    headers: &[(String, String)],
) -> std::result::Result<WebSocketStream<MaybeTlsStream<TcpStream>>, String> {
    let parsed = reqwest::Url::parse(url_str).map_err(|e| e.to_string())?;
    if !matches!(parsed.scheme(), "ws" | "wss") {
        return Err("not a ws(s) URL".into());
    }
    // Canonical host (`::1`, not `[::1]`): `host_str` brackets IPv6
    // literals, which neither DNS lookup nor scope matching accept.
    let host = Scope::canonical_host(&parsed).ok_or("missing host")?;
    let port = parsed
        .port_or_known_default()
        .ok_or("could not determine port")?;
    let addrs = tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    .map_err(|_| "DNS lookup timed out".to_owned())?
    .map_err(|e| e.to_string())?;
    let authorized: Vec<_> = addrs
        .into_iter()
        .filter(|addr| scope.allows_resolved_ip(&host, addr.ip()))
        .collect();
    if authorized.is_empty() {
        return Err(format!(
            "no DNS answer for {host} is inside the configured scope"
        ));
    }
    // Try every authorized answer: a dead first address must not fail
    // a socket whose later answers are reachable.
    let mut last_error = String::new();
    for address in authorized {
        let tcp = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(address)).await {
            Ok(Ok(tcp)) => tcp,
            Ok(Err(error)) => {
                last_error = error.to_string();
                continue;
            }
            Err(_) => {
                "connect timed out".clone_into(&mut last_error);
                continue;
            }
        };
        let uri: tokio_tungstenite::tungstenite::http::Uri = url_str
            .parse()
            .map_err(|_| "invalid WebSocket URI".to_owned())?;
        let mut builder = ClientRequestBuilder::new(uri);
        for (name, value) in headers {
            builder = builder.with_header(name.clone(), value.clone());
        }
        match tokio::time::timeout(
            CONNECT_TIMEOUT,
            client_async_tls_with_config(builder, tcp, None, None),
        )
        .await
        {
            Ok(Ok((stream, _response))) => return Ok(stream),
            Ok(Err(error)) => last_error = error.to_string(),
            Err(_) => "WebSocket handshake timed out".clone_into(&mut last_error),
        }
    }
    Err(last_error)
}

/// A plain replay/mutation proof: what was sent and what came back. Never a
/// vulnerability claim; `status` stays `Observed`.
fn replay_finding(
    session: SessionId,
    socket_url: &str,
    sent_payload: &str,
    response: &[String],
) -> Finding {
    let mut finding = Finding::new(
        session,
        FindingKind::WebSocketReplay,
        Some(socket_url.to_owned()),
        format!(
            "replayed WebSocket frame on {socket_url}: {} response frame(s) observed",
            response.len()
        ),
        Confidence::Medium,
        Provenance::new(Source::Active, Some(format!("ws_replay {socket_url}"))),
    );
    let observations = vec![sent_observation(socket_url, sent_payload, response)];
    finding = attach(
        finding,
        "ws_replay",
        None,
        webrev_core::EvidenceVerdict::Observed,
        observations,
        "Verbatim or mutated resend of a captured frame; proves reproducibility only, not a \
         vulnerability. A cross-account comparison (account_b) is required for an access-control \
         signal.",
    );
    finding.status = FindingStatus::Observed;
    finding
}

fn sent_observation(
    socket_url: &str,
    sent_payload: &str,
    response: &[String],
) -> ResponseObservation {
    let body = response.join("\n");
    let (body, body_truncated) = body_excerpt(body.as_bytes());
    ResponseObservation {
        role: "ws replay".into(),
        method: "WS".into(),
        url: socket_url.to_owned(),
        status: 0,
        authenticated: true,
        content_type: String::new(),
        body_bytes: sent_payload.len(),
        excerpt: bounded(sent_payload),
        body,
        body_truncated,
    }
}

/// Build the cross-account `Idor` finding when the same payload, sent under
/// two different accounts, produced byte-identical, non-empty responses.
/// Mirrors `bola::check_pair`'s signal exactly, with the WebSocket responses
/// standing in for the two accounts' HTTP bodies.
fn cross_account_signal(
    session: SessionId,
    socket_url: &str,
    own_a: &str,
    own_b: &str,
    account_a: &AuthConfig,
    account_b: &AuthConfig,
) -> Option<Finding> {
    if own_a.is_empty() || own_b.is_empty() || account_a == account_b {
        return None;
    }
    let b_reads_a = own_a == own_b;
    if !b_reads_a {
        return None;
    }
    let observations = vec![
        ResponseObservation {
            role: "account A response".into(),
            method: "WS".into(),
            url: socket_url.to_owned(),
            status: 0,
            authenticated: true,
            content_type: String::new(),
            body_bytes: own_a.len(),
            excerpt: bounded(own_a),
            body: body_excerpt(own_a.as_bytes()).0,
            body_truncated: body_excerpt(own_a.as_bytes()).1,
        },
        ResponseObservation {
            role: "account B response (same frame)".into(),
            method: "WS".into(),
            url: socket_url.to_owned(),
            status: 0,
            authenticated: true,
            content_type: String::new(),
            body_bytes: own_b.len(),
            excerpt: bounded(own_b),
            body: body_excerpt(own_b.as_bytes()).0,
            body_truncated: body_excerpt(own_b.as_bytes()).1,
        },
    ];
    let mut finding = attach(
        idor_finding(
            session,
            socket_url,
            format!("cross-account WebSocket replay signal on {socket_url}"),
        ),
        "ws_replay_cross_account",
        None,
        webrev_core::EvidenceVerdict::Signal,
        observations,
        "The same WebSocket frame, resent under two different account credentials, produced \
         byte-identical, non-empty responses. Confirm the frame addresses an object owned by \
         account A and that account B has no legitimate access; a broadcast/public message or \
         an unauthenticated echo endpoint can produce this signal without any access-control bug.",
    );
    if let Some(evidence) = finding.evidence.as_mut() {
        evidence.diff = comparison(own_a.as_bytes(), own_b.as_bytes(), b_reads_a, false);
    }
    Some(finding)
}

#[cfg(test)]
mod tests;
