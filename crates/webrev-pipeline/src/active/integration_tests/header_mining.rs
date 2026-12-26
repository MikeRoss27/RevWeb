//! Header-mining twins: a target trusting internal headers, its
//! healthy twin, the shared budget and the 429 stop.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

fn mining_config(max_requests: usize, cap: usize) -> OpsecConfig {
    let mut opsec = config();
    opsec.active = ActiveLimits {
        max_requests,
        header_mining: true,
        header_mining_max_candidates: cap,
        ..ActiveLimits::default()
    };
    opsec
}

fn header_value(request: &str, name: &str) -> Option<String> {
    request.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().to_owned())
    })
}

fn mining_findings(findings: &[Finding]) -> Vec<&Finding> {
    findings
        .iter()
        .filter(|f| f.value.starts_with("header mining:"))
        .collect()
}

/// Vulnerable twin: trusts `X-Internal-User-Id` (reflected) and
/// `X-Debug: 1`; volatile counter/timestamp in every response.
fn vulnerable_twin() -> Fixture {
    let counter = AtomicUsize::new(0);
    Fixture::new(move |request| {
        let n = counter.fetch_add(1, Ordering::SeqCst);
        let user = header_value(request, "x-internal-user-id")
            .map(|v| format!(",\"user\":\"{v}\""))
            .unwrap_or_default();
        let debug = header_value(request, "x-debug")
            .filter(|v| v == "1")
            .map(|_| ",\"debug\":true,\"trace\":\"internal\"")
            .unwrap_or_default();
        Reply::json(format!(
            "{{\"ok\":true,\"counter\":{n},\"ts\":{}{user}{debug}}}",
            1_700_000_000 + n
        ))
    })
}

fn healthy_twin() -> Fixture {
    let counter = AtomicUsize::new(0);
    Fixture::new(move |_request| {
        let n = counter.fetch_add(1, Ordering::SeqCst);
        Reply::json(format!(
            "{{\"ok\":true,\"counter\":{n},\"ts\":{}}}",
            1_700_000_000 + n
        ))
    })
}

#[tokio::test]
async fn mining_detects_trusted_headers_on_vulnerable_twin() {
    let fixture = vulnerable_twin();
    // Cap covers the maison head: both trusted headers are in it.
    let findings = scan(&fixture, &["/"], &mining_config(400, 60)).await;
    let mined = mining_findings(&findings);
    let names: Vec<&str> = mined.iter().map(|f| f.value.as_str()).collect();
    assert!(
        names.iter().any(|v| v.contains("X-Internal-User-Id")),
        "{names:?}"
    );
    assert!(names.iter().any(|v| v.contains("X-Debug")), "{names:?}");
    assert_eq!(mined.len(), 2, "{names:?}");
    // Evidence is a Signal with baseline/candidate/confirmation.
    let evidence = mined[0].evidence.as_ref().unwrap();
    assert_eq!(evidence.check, "header_mining");
    assert_eq!(evidence.observations.len(), 3);
}

#[tokio::test]
async fn mining_zero_false_positives_on_healthy_twin() {
    let fixture = healthy_twin();
    let findings = scan(&fixture, &["/"], &mining_config(400, 60)).await;
    assert_eq!(mining_findings(&findings).len(), 0);
    let coverage = coverage(&findings);
    let check = &coverage.checks["header_mining"];
    assert_eq!(check.executed, 1);
    assert_eq!(check.findings, 0);
}

#[tokio::test]
async fn mining_respects_shared_request_budget_in_hits() {
    let fixture = healthy_twin();
    // Budget far below baseline + candidates: wire hits never exceed it.
    let findings = scan(&fixture, &["/"], &mining_config(10, 500)).await;
    let hits = fixture.requests.lock().unwrap().len();
    assert!(hits <= 10, "hits {hits} over budget");
    assert!(coverage(&findings).budget_exhausted);
}

#[tokio::test]
async fn mining_stops_on_429() {
    let counter = AtomicUsize::new(0);
    let fixture = Fixture::new(move |_request| {
        let n = counter.fetch_add(1, Ordering::SeqCst);
        if n >= 8 {
            Reply {
                status: 429,
                ..Reply::json("{\"error\":\"slow down\"}")
            }
        } else {
            Reply::json("{\"ok\":true}")
        }
    });
    let findings = scan(&fixture, &["/"], &mining_config(400, 200)).await;
    let hits = fixture.requests.lock().unwrap().len();
    // Baseline 3 + a few candidates, then the 429 stops mining;
    // other active checks share the fixture, so allow their traffic
    // but mining itself must not run its 200 candidates.
    assert!(hits < 120, "hits {hits}: mining did not stop on 429");
    assert_eq!(mining_findings(&findings).len(), 0);
    let check = &coverage(&findings).checks["header_mining"];
    assert!(check.inconclusive >= 1, "{check:?}");
}

#[tokio::test]
async fn mining_off_by_default_sends_no_candidate_headers() {
    let fixture = vulnerable_twin();
    let findings = scan(&fixture, &["/"], &config()).await;
    assert_eq!(mining_findings(&findings).len(), 0);
    let requests = fixture.requests.lock().unwrap();
    assert!(
        requests
            .iter()
            .all(|r| header_value(r, "x-internal-user-id").is_none()),
        "candidate header sent without opt-in"
    );
    let check = &coverage(&findings).checks["header_mining"];
    assert_eq!(check.not_selected, 1);
}

#[tokio::test]
async fn mining_negative_control_blocks_header_echo_false_positives() {
    // Every unknown header changes the response (echo page): the
    // negative control must make the origin inconclusive, with
    // zero findings instead of one per candidate.
    let fixture = Fixture::new(|request| {
        let names: Vec<&str> = request
            .lines()
            .skip(1)
            .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim()))
            .collect();
        Reply::json(format!("{{\"headers\":{:?}}}", names.join(",")))
    });
    let findings = scan(&fixture, &["/"], &mining_config(400, 60)).await;
    assert_eq!(mining_findings(&findings).len(), 0);
    let check = &coverage(&findings).checks["header_mining"];
    assert!(check.inconclusive >= 1, "{check:?}");
}

#[tokio::test]
async fn mining_truncated_candidate_list_is_inconclusive_not_negative() {
    let fixture = healthy_twin();
    let findings = scan(&fixture, &["/"], &mining_config(400, 5)).await;
    assert_eq!(mining_findings(&findings).len(), 0);
    let check = &coverage(&findings).checks["header_mining"];
    assert!(check.inconclusive >= 1, "{check:?}");
    assert_eq!(check.negative, 0, "{check:?}");
}
