//! Param-mining twins: a target honouring a hidden debug parameter
//! and a statically extracted name, its healthy twin, the shared
//! budget, the 429 stop and the never-send list.

use super::fixture::query;
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

fn param_config(max_requests: usize, cap: usize) -> OpsecConfig {
    let mut opsec = config();
    opsec.active = ActiveLimits {
        max_requests,
        param_mining: true,
        param_mining_max_candidates: cap,
        ..ActiveLimits::default()
    };
    opsec
}

async fn scan_mining(
    fixture: &Fixture,
    paths: &[&str],
    opsec: &OpsecConfig,
    inputs: &MiningInputs,
) -> Vec<Finding> {
    let mut owned;
    let opsec = if opsec.auth_origins.is_empty() {
        owned = opsec.clone();
        owned.auth_origins =
            webrev_core::auth_origins_from_seeds(std::slice::from_ref(&fixture.origin));
        &owned
    } else {
        opsec
    };
    let endpoints: Vec<_> = paths
        .iter()
        .map(|path| {
            Endpoint::new(
                format!("{}{path}", fixture.origin),
                Method::Get,
                Source::Html,
            )
        })
        .collect();
    run_active_scan_mining(
        opsec,
        &Scope::new(vec!["127.0.0.1".into()], vec![]),
        SessionId::new(),
        &endpoints,
        inputs,
        CancellationToken::new(),
    )
    .await
    .unwrap()
}

fn param_findings(findings: &[Finding]) -> Vec<&Finding> {
    findings
        .iter()
        .filter(|f| f.value.starts_with("param mining:"))
        .collect()
}

fn static_input(names: &[&str]) -> MiningInputs {
    MiningInputs {
        params: ParamMiningInput {
            static_names: names.iter().map(|n| (None, (*n).to_owned())).collect(),
            user_names: Vec::new(),
        },
        ..MiningInputs::default()
    }
}

/// Vulnerable twin: `?debug=1` exposes a trace, the statically
/// extracted `internal_preview` reflects its value; volatile
/// counter/timestamp in every response.
fn vulnerable_twin() -> Fixture {
    let counter = AtomicUsize::new(0);
    Fixture::new(move |request| {
        let n = counter.fetch_add(1, Ordering::SeqCst);
        let params = query(request);
        let get = |name: &str| {
            params
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        };
        let debug = get("debug")
            .filter(|v| v == "1")
            .map(|_| ",\"debug\":true,\"trace\":\"internal\"")
            .unwrap_or_default();
        let preview = get("internal_preview")
            .map(|v| format!(",\"preview\":\"{v}\""))
            .unwrap_or_default();
        Reply::json(format!(
            "{{\"ok\":true,\"counter\":{n},\"ts\":{}{debug}{preview}}}",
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
async fn param_mining_detects_hidden_params_on_vulnerable_twin() {
    let fixture = vulnerable_twin();
    // Static name first, then the maison core head (debug is first).
    let findings = scan_mining(
        &fixture,
        &["/"],
        &param_config(400, 20),
        &static_input(&["internal_preview"]),
    )
    .await;
    let mined = param_findings(&findings);
    let names: Vec<&str> = mined.iter().map(|f| f.value.as_str()).collect();
    assert_eq!(mined.len(), 2, "{names:?}");
    assert!(
        names.iter().any(|v| v.contains("internal_preview")),
        "{names:?}"
    );
    assert!(names.iter().any(|v| v.contains("debug")), "{names:?}");
    // Evidence is a Signal with baseline/candidate/confirmation.
    let evidence = mined[0].evidence.as_ref().unwrap();
    assert_eq!(evidence.check, "param_mining");
    assert_eq!(evidence.observations.len(), 3);
    let roles: Vec<&str> = evidence
        .observations
        .iter()
        .map(|o| o.role.as_str())
        .collect();
    assert_eq!(roles, ["baseline", "candidate", "confirmation"]);
}

#[tokio::test]
async fn param_mining_zero_false_positives_on_healthy_twin() {
    let fixture = healthy_twin();
    let findings = scan_mining(
        &fixture,
        &["/"],
        &param_config(400, 60),
        &MiningInputs::default(),
    )
    .await;
    assert_eq!(param_findings(&findings).len(), 0);
    let check = &coverage(&findings).checks["param_mining"];
    assert_eq!(check.executed, 1);
    assert_eq!(check.findings, 0);
}

#[tokio::test]
async fn param_mining_static_name_wins_the_cap_over_core() {
    // Cap 1: only the statically extracted name is tested, the
    // core's debug never reaches the wire.
    let fixture = vulnerable_twin();
    let findings = scan_mining(
        &fixture,
        &["/"],
        &param_config(400, 1),
        &static_input(&["internal_preview"]),
    )
    .await;
    let mined = param_findings(&findings);
    assert_eq!(
        mined.len(),
        1,
        "{:?}",
        mined.iter().map(|f| &f.value).collect::<Vec<_>>()
    );
    assert!(mined[0].value.contains("internal_preview"));
    let requests = fixture.requests.lock().unwrap();
    assert!(
        requests
            .iter()
            .all(|r| !query(r).iter().any(|(k, _)| k == "debug")),
        "core candidate sent ahead of static extraction"
    );
    // Truncated list: inconclusive, never a complete negative.
    let check = &coverage(&findings).checks["param_mining"];
    assert!(check.inconclusive >= 1, "{check:?}");
    assert_eq!(check.negative, 0, "{check:?}");
}

#[tokio::test]
async fn param_mining_respects_shared_request_budget_in_hits() {
    let fixture = healthy_twin();
    let findings = scan_mining(
        &fixture,
        &["/"],
        &param_config(10, 500),
        &MiningInputs::default(),
    )
    .await;
    let hits = fixture.requests.lock().unwrap().len();
    assert!(hits <= 10, "hits {hits} over budget");
    assert!(coverage(&findings).budget_exhausted);
}

#[tokio::test]
async fn param_mining_stops_on_429() {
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
    let findings = scan_mining(
        &fixture,
        &["/"],
        &param_config(400, 200),
        &MiningInputs::default(),
    )
    .await;
    let hits = fixture.requests.lock().unwrap().len();
    assert!(hits < 120, "hits {hits}: mining did not stop on 429");
    assert_eq!(param_findings(&findings).len(), 0);
    let check = &coverage(&findings).checks["param_mining"];
    assert!(check.inconclusive >= 1, "{check:?}");
}

#[tokio::test]
async fn param_mining_off_by_default_sends_no_candidate_params() {
    let fixture = vulnerable_twin();
    let findings = scan(&fixture, &["/"], &config()).await;
    assert_eq!(param_findings(&findings).len(), 0);
    let requests = fixture.requests.lock().unwrap();
    assert!(
        requests.iter().all(|r| {
            !query(r)
                .iter()
                .any(|(k, v)| k == "debug" || v.contains("revweb-canary"))
        }),
        "candidate param sent without opt-in"
    );
    let check = &coverage(&findings).checks["param_mining"];
    assert_eq!(check.not_selected, 1);
}

#[tokio::test]
async fn param_mining_negative_control_blocks_echo_false_positives() {
    // Every query parameter is echoed back: the negative control
    // must make the origin inconclusive, zero findings.
    let fixture = Fixture::new(|request| {
        let echoed: Vec<String> = query(request)
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        Reply::json(format!("{{\"echo\":\"{}\"}}", echoed.join("&")))
    });
    let findings = scan_mining(
        &fixture,
        &["/"],
        &param_config(400, 60),
        &MiningInputs::default(),
    )
    .await;
    assert_eq!(param_findings(&findings).len(), 0);
    let check = &coverage(&findings).checks["param_mining"];
    assert!(check.inconclusive >= 1, "{check:?}");
}

#[tokio::test]
async fn param_mining_never_sends_credential_or_destructive_names() {
    // Banned names arrive from every source: static extraction,
    // the operator list, and the embedded core head itself
    // (token/key/secret/signature/action sit inside cap 128).
    let fixture = healthy_twin();
    let mut inputs = static_input(&["password", "delete", "session_id"]);
    inputs.params.user_names = ["access_token", "csrf_token", "action", "logout", "pay"]
        .iter()
        .map(|n| (*n).to_owned())
        .collect();
    let findings = scan_mining(&fixture, &["/"], &param_config(600, 128), &inputs).await;
    assert_eq!(param_findings(&findings).len(), 0);
    let banned = [
        "password",
        "delete",
        "session_id",
        "access_token",
        "csrf_token",
        "action",
        "logout",
        "pay",
        "token",
        "key",
        "secret",
        "signature",
    ];
    let requests = fixture.requests.lock().unwrap();
    for request in requests.iter() {
        for (name, _) in query(request) {
            assert!(
                !banned.contains(&name.as_str()),
                "banned param sent: {name}"
            );
        }
    }
}

#[tokio::test]
async fn param_mining_confirmation_must_reproduce() {
    // Reacts to debug=1 exactly once: the unit confirmation sees
    // the baseline response, so no finding is reported.
    let debug_hits = AtomicUsize::new(0);
    let fixture = Fixture::new(move |request| {
        let is_debug = query(request).iter().any(|(k, v)| k == "debug" && v == "1");
        if is_debug && debug_hits.fetch_add(1, Ordering::SeqCst) == 0 {
            Reply::json("{\"ok\":true,\"debug\":true}")
        } else {
            Reply::json("{\"ok\":true}")
        }
    });
    let findings = scan_mining(
        &fixture,
        &["/"],
        &param_config(400, 20),
        &MiningInputs::default(),
    )
    .await;
    assert_eq!(param_findings(&findings).len(), 0);
}

#[tokio::test]
async fn param_mining_appends_without_overwriting_existing_query() {
    // The only endpoint already carries ?page=1&debug=0: debug is
    // known-present (never duplicated/overwritten), other
    // candidates append behind the existing query.
    let fixture = vulnerable_twin();
    let findings = scan_mining(
        &fixture,
        &["/?page=1&debug=0"],
        &param_config(400, 20),
        &static_input(&["internal_preview"]),
    )
    .await;
    let mined = param_findings(&findings);
    assert_eq!(
        mined.len(),
        1,
        "{:?}",
        mined.iter().map(|f| &f.value).collect::<Vec<_>>()
    );
    assert!(mined[0].value.contains("internal_preview"));
    let requests = fixture.requests.lock().unwrap();
    for request in requests.iter() {
        let params = query(request);
        // Classic checks fuzz the existing parameters in place
        // (2 params); mining appends a third. Only mining traffic
        // is held to append-only.
        if params.len() <= 2 {
            continue;
        }
        let debugs: Vec<&str> = params
            .iter()
            .filter(|(k, _)| k == "debug")
            .map(|(_, v)| v.as_str())
            .collect();
        assert!(
            debugs.len() <= 1 && debugs.iter().all(|v| *v == "0"),
            "{params:?}"
        );
        if params.iter().any(|(k, _)| k == "internal_preview") {
            assert!(
                params.iter().any(|(k, v)| k == "page" && v == "1"),
                "existing query not preserved: {params:?}"
            );
        }
    }
}

#[tokio::test]
async fn param_mining_skips_query_credential_urls() {
    // The only endpoint carries a query token: it is never mined
    // (the credential would be repeated hundreds of times).
    let fixture = healthy_twin();
    let findings = scan_mining(
        &fixture,
        &["/?token=abc123"],
        &param_config(400, 20),
        &MiningInputs::default(),
    )
    .await;
    assert_eq!(param_findings(&findings).len(), 0);
    let requests = fixture.requests.lock().unwrap();
    assert!(
        requests
            .iter()
            .all(|r| !r.contains("revweb-canary") && !r.contains("revweb-control")),
        "mining traffic sent to a query-credential URL"
    );
    let check = &coverage(&findings).checks["param_mining"];
    assert!(check.not_selected >= 1, "{check:?}");
}

#[tokio::test]
async fn param_mining_503_candidate_is_inconclusive() {
    let fixture = Fixture::new(|request| {
        if query(request).iter().any(|(k, _)| k == "preview") {
            Reply {
                status: 503,
                ..Reply::json("{\"error\":\"backend down\"}")
            }
        } else {
            Reply::json("{\"ok\":true}")
        }
    });
    let findings = scan_mining(
        &fixture,
        &["/"],
        &param_config(400, 20),
        &MiningInputs::default(),
    )
    .await;
    assert_eq!(param_findings(&findings).len(), 0);
    let check = &coverage(&findings).checks["param_mining"];
    assert!(check.inconclusive >= 1, "{check:?}");
    assert_eq!(check.negative, 0, "{check:?}");
}

#[tokio::test]
async fn both_mining_checks_share_one_sub_budget() {
    // Header + param mining under a small hard budget: total wire
    // hits never exceed it, and the second check records
    // inconclusive rather than a clean negative when the shared
    // mining ceiling is already spent.
    let fixture = healthy_twin();
    let mut opsec = param_config(40, 500);
    opsec.active.header_mining = true;
    opsec.active.header_mining_max_candidates = 500;
    let findings = scan_mining(&fixture, &["/"], &opsec, &MiningInputs::default()).await;
    let hits = fixture.requests.lock().unwrap().len();
    assert!(hits <= 40, "hits {hits} over hard budget");
    assert_eq!(param_findings(&findings).len(), 0);
    let coverage = coverage(&findings);
    assert!(coverage.checks["header_mining"].executed >= 1);
    let param = &coverage.checks["param_mining"];
    assert!(param.inconclusive >= 1, "{param:?}");
    assert_eq!(param.negative, 0, "{param:?}");
}
