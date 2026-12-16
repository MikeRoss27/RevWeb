use super::super::{
    bola_diff::{body_excerpt, comparison},
    client::idor_finding,
    evidence::attach,
};
use super::bounded;
use webrev_core::{
    AuthConfig, Confidence, Finding, FindingKind, FindingStatus, Provenance, ResponseObservation,
    SessionId, Source,
};

/// A plain replay/mutation proof: what was sent and what came back. Never a
/// vulnerability claim; `status` stays `Observed`.
pub(super) fn replay_finding(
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
pub(super) fn cross_account_signal(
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
