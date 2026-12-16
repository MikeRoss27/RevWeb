use super::*;
use std::collections::BTreeSet;
use webrev_core::{FindingKind, OpsecConfig};

#[path = "dynamic/test_fixture.rs"]
mod fixture;
use fixture::LocalBrowserFixture;

#[test]
fn browser_scope_filters_subresources_and_redirects() {
    let scope = Scope::new(
        vec!["example.com".into()],
        vec!["excluded.example.com".into()],
    );
    assert!(browser_request_allowed(
        &scope,
        "https://example.com/app.js"
    ));
    assert!(browser_request_allowed(&scope, "wss://example.com/socket"));
    assert!(!browser_request_allowed(
        &scope,
        "https://other.test/app.js"
    ));
    assert!(!browser_request_allowed(
        &scope,
        "https://excluded.example.com/x"
    ));
    assert!(!browser_request_allowed(
        &scope,
        "https://user@example.com/x"
    ));
    // WHATWG spellings: backslash authority and numeric-IP loopback.
    assert!(!browser_request_allowed(
        &scope,
        r"https://evil.example\@example.com/x"
    ));
    assert!(!browser_request_allowed(&scope, "http://2130706433/x"));

    let cidr_excluded = Scope::new(vec!["example.com".into()], vec!["192.0.2.7".into()]);
    assert!(
        !browser_request_allowed(&cidr_excluded, "https://example.com/"),
        "Chromium cannot verify a hostname's resolved address before navigation"
    );
    let exact_ip_excluded = Scope::new(vec!["example.com".into()], vec!["192.0.2.7".into()]);
    assert!(!browser_request_allowed(
        &exact_ip_excluded,
        "https://example.com/"
    ));
}

#[tokio::test]
#[ignore = "requires a local Chromium/Chrome installation"]
async fn observes_requesting_documents_from_chromium() {
    let fixture = LocalBrowserFixture::start();
    let profile = BrowserProfile::from_opsec(&OpsecConfig::default())
        .expect("profile")
        .with_scope(Scope::new(vec!["127.0.0.1".into()], vec![]))
        .with_interaction_policy(InteractionPolicy::ObserveOnly);
    let pool = BrowserPool::new(1);
    let report = run_dynamic_with_report(
        &pool,
        &profile,
        &format!("{}/provenance-entry", fixture.origin),
        Duration::from_secs(2),
        SessionId::new(),
        CancellationToken::new(),
    )
    .await
    .expect("capture local documents");
    pool.shutdown().await;

    let finding = |path: &str| {
        report
            .findings
            .iter()
            .find(|finding| {
                finding
                    .url
                    .as_deref()
                    .is_some_and(|url| url.ends_with(path))
            })
            .unwrap_or_else(|| panic!("missing local endpoint {path}"))
    };
    let origins = |path: &str| {
        finding(path)
            .provenances
            .iter()
            .filter_map(|provenance| provenance.location.as_deref())
            .collect::<BTreeSet<_>>()
    };
    let page = format!("{}/provenance-page", fixture.origin);
    let child = format!("{}/provenance-child", fixture.origin);
    assert_eq!(
        origins("/provenance-shared"),
        BTreeSet::from([page.as_str(), child.as_str()]),
    );
    assert!(origins("/provenance-entry").is_empty());
    assert!(origins("/provenance-page").is_empty());
    for (name, document) in [
        ("/socket/provenance-page", page.as_str()),
        ("/socket/provenance-child", child.as_str()),
    ] {
        assert_eq!(origins(name), BTreeSet::from([document]));
        assert!(fixture
            .requests
            .lock()
            .expect("requests")
            .contains(&format!("UPGRADE {name}")));
    }
}

#[tokio::test]
#[ignore = "requires a local Chromium/Chrome installation"]
async fn dynamic_run_smoke() {
    let fixture = LocalBrowserFixture::start();
    let scope = Scope::new(vec!["127.0.0.1".into()], vec![]);
    let profile = BrowserProfile::from_opsec(&OpsecConfig::default())
        .expect("profile")
        .with_scope(scope);
    let pool = BrowserPool::new(1);
    let report = run_dynamic_with_report(
        &pool,
        &profile,
        &fixture.origin,
        Duration::from_secs(2),
        SessionId::new(),
        CancellationToken::new(),
    )
    .await
    .expect("dynamic run");
    pool.shutdown().await;

    assert!(report.findings.iter().any(|finding| finding
        .url
        .as_deref()
        .is_some_and(|url| url.ends_with("/api/captured"))));
    let requests = fixture.requests.lock().expect("request log");
    assert!(requests.iter().any(|path| path.ends_with(" /app.js")));
    assert!(requests.iter().any(|path| path.ends_with(" /api/captured")));
    assert!(!requests.iter().any(|path| path.ends_with(" /out-of-scope")));
    assert!(requests.iter().any(|path| path.ends_with(" /onload-post")));
    // Default Explore must not click the "Delete account" button; it records it.
    assert!(!requests.iter().any(|path| path.ends_with(" /click-delete")));
    assert!(report
        .refused_interactions
        .iter()
        .any(|interaction| interaction.reason == "delete"));
    assert!(requests.iter().any(|request| request == "GET /same"));
    assert!(requests.iter().any(|request| request == "POST /same"));
    assert_eq!(
        report
            .findings
            .iter()
            .filter(|finding| finding
                .url
                .as_deref()
                .is_some_and(|url| url.ends_with("/same")))
            .count(),
        2
    );
    assert!(report
        .refused_requests
        .iter()
        .any(|request| request.url.ends_with("/out-of-scope")
            && request.reason == crate::RefusalReason::OutOfScope));
}

#[tokio::test]
#[ignore = "requires a local Chromium/Chrome installation"]
async fn observation_only_refuses_page_post_and_does_not_click() {
    let fixture = LocalBrowserFixture::start();
    let profile = BrowserProfile::from_opsec(&OpsecConfig::default())
        .expect("profile")
        .with_scope(Scope::new(vec!["127.0.0.1".into()], vec![]))
        .with_interaction_policy(InteractionPolicy::ObserveOnly);
    let pool = BrowserPool::new(1);
    let session = SessionId::new();
    let report = run_dynamic_with_report(
        &pool,
        &profile,
        &fixture.origin,
        Duration::from_secs(2),
        session,
        CancellationToken::new(),
    )
    .await
    .expect("observation capture");
    pool.shutdown().await;
    let requests = fixture.requests.lock().expect("request log");
    assert!(requests.iter().any(|path| path.ends_with(" /api/captured")));
    assert!(!requests.iter().any(|path| path.ends_with(" /onload-post")));
    assert!(!requests.iter().any(|path| path.ends_with(" /click-delete")));
    assert!(!requests.iter().any(|path| path.ends_with(" /out-of-scope")));
    assert!(report
        .refused_requests
        .iter()
        .any(|request| request.method == "POST"
            && request.url.ends_with("/onload-post")
            && request.reason == crate::RefusalReason::MethodRestricted));
    assert!(report
        .refused_requests
        .iter()
        .any(|request| request.url.ends_with("/out-of-scope")
            && request.reason == crate::RefusalReason::OutOfScope));
    assert!(!report
        .findings
        .iter()
        .any(|finding| finding.kind == FindingKind::Endpoint
            && finding
                .url
                .as_deref()
                .is_some_and(|url| url.ends_with("/onload-post")
                    || url.ends_with("/out-of-scope")
                    || url.ends_with("/click-delete"))));
    let coverage =
        report.coverage_finding(session, &fixture.origin, InteractionPolicy::ObserveOnly);
    assert_eq!(coverage.kind, FindingKind::ScanCoverage);
    let evidence: serde_json::Value = serde_json::from_str(&coverage.value).expect("coverage JSON");
    assert_eq!(evidence["complete"], false);
    assert_eq!(evidence["policy"], "ObserveOnly");
    assert!(evidence["refused_request_count"].as_u64().expect("count") >= 2);
    assert!(evidence["refused_requests"]
        .as_array()
        .expect("requests")
        .iter()
        .any(|request| request["reason"] == "MethodRestricted" && request["method"] == "POST"));
}

#[tokio::test]
#[ignore = "requires a local Chromium/Chrome installation"]
async fn explore_never_clicks_destructive_controls_and_records_refusals() {
    let fixture = LocalBrowserFixture::start();
    let profile = BrowserProfile::from_opsec(&OpsecConfig::default())
        .expect("profile")
        .with_scope(Scope::new(vec!["127.0.0.1".into()], vec![]));
    assert_eq!(profile.interaction_policy, InteractionPolicy::Explore);
    let pool = BrowserPool::new(1);
    let session = SessionId::new();
    let report = run_dynamic_with_report(
        &pool,
        &profile,
        &format!("{}/destructive-ui", fixture.origin),
        Duration::from_secs(3),
        session,
        CancellationToken::new(),
    )
    .await
    .expect("explore capture");
    pool.shutdown().await;
    let requests = fixture.requests.lock().expect("request log");
    assert!(
        requests.iter().any(|r| r == "GET /ui-safe"),
        "benign control is still exercised: {requests:?}"
    );
    for forbidden in ["/ui-delete", "/ui-signout", "/ui-pay", "/ui-form-post"] {
        assert!(
            !requests.iter().any(|r| r.ends_with(forbidden)),
            "{forbidden} must not be requested: {requests:?}"
        );
    }
    assert_eq!(report.refused_interaction_count, 4);
    let reasons: Vec<_> = report
        .refused_interactions
        .iter()
        .map(|i| i.reason.as_str())
        .collect();
    for expected in ["delete", "sign_out", "pay", "non_get_form"] {
        assert!(
            reasons.iter().any(|r| r.contains(expected)),
            "{expected} in {reasons:?}"
        );
    }
    let coverage = report.coverage_finding(session, &fixture.origin, InteractionPolicy::Explore);
    let evidence: serde_json::Value = serde_json::from_str(&coverage.value).unwrap();
    assert_eq!(evidence["complete"], false);
    assert_eq!(evidence["refused_interaction_count"], 4);
}

#[tokio::test]
#[ignore = "requires a local Chromium/Chrome installation"]
async fn aria_widget_roles_are_clicked_or_refused_like_buttons() {
    // role=checkbox/menuitem widgets (custom components, not native <button>)
    // were entirely invisible to the active driver before it covered ARIA
    // widget roles beyond [role=button].
    let fixture = LocalBrowserFixture::start();
    let profile = BrowserProfile::from_opsec(&OpsecConfig::default())
        .expect("profile")
        .with_scope(Scope::new(vec!["127.0.0.1".into()], vec![]));
    let pool = BrowserPool::new(1);
    let report = run_dynamic_with_report(
        &pool,
        &profile,
        &format!("{}/aria-widgets", fixture.origin),
        Duration::from_secs(3),
        SessionId::new(),
        CancellationToken::new(),
    )
    .await
    .expect("dynamic run");
    pool.shutdown().await;
    let requests = fixture.requests.lock().expect("request log");
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.ends_with("/aria-checkbox-toggle"))
            .count(),
        1,
        "role=checkbox should be clicked exactly once: {requests:?}"
    );
    assert!(
        !requests
            .iter()
            .any(|r| r.ends_with("/aria-menuitem-delete")),
        "role=menuitem labeled Delete item must never be clicked: {requests:?}"
    );
    assert!(
        report
            .refused_interactions
            .iter()
            .any(|i| i.reason == "delete"),
        "the destructive menuitem should be recorded as refused: {:?}",
        report.refused_interactions
    );
}

#[tokio::test]
#[ignore = "requires a local Chromium/Chrome installation"]
async fn select_never_switches_to_a_destructive_looking_option() {
    let fixture = LocalBrowserFixture::start();
    let profile = BrowserProfile::from_opsec(&OpsecConfig::default())
        .expect("profile")
        .with_scope(Scope::new(vec!["127.0.0.1".into()], vec![]));
    let pool = BrowserPool::new(1);
    run_dynamic_with_report(
        &pool,
        &profile,
        &format!("{}/select-destructive-option", fixture.origin),
        Duration::from_secs(3),
        SessionId::new(),
        CancellationToken::new(),
    )
    .await
    .expect("dynamic run");
    pool.shutdown().await;
    let requests = fixture.requests.lock().expect("request log");
    assert!(
        requests.iter().any(|r| r.ends_with("/select-all")),
        "the safe option should be selected: {requests:?}"
    );
    assert!(
        !requests.iter().any(|r| r.ends_with("/select-delete")),
        "the destructive-looking option must never be selected: {requests:?}"
    );
}

#[tokio::test]
#[ignore = "requires a local Chromium/Chrome installation"]
async fn select_change_fires_exactly_once_across_the_whole_dwell() {
    let fixture = LocalBrowserFixture::start();
    let profile = BrowserProfile::from_opsec(&OpsecConfig::default())
        .expect("profile")
        .with_scope(Scope::new(vec!["127.0.0.1".into()], vec![]));
    let pool = BrowserPool::new(1);
    run_dynamic_with_report(
        &pool,
        &profile,
        &format!("{}/select-safe", fixture.origin),
        Duration::from_secs(5),
        SessionId::new(),
        CancellationToken::new(),
    )
    .await
    .expect("dynamic run");
    pool.shutdown().await;
    let requests = fixture.requests.lock().expect("request log");
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.ends_with("/select-changed"))
            .count(),
        1,
        "select change should fire exactly once across the dwell, not every pass: {requests:?}"
    );
}

#[tokio::test]
#[ignore = "requires a local Chromium/Chrome installation"]
async fn native_input_controls_are_clicked_or_refused_like_buttons() {
    // input[type=submit|button|reset] were entirely invisible to the active
    // driver before it covered more than `<button>`/`[role=button]`.
    let fixture = LocalBrowserFixture::start();
    let profile = BrowserProfile::from_opsec(&OpsecConfig::default())
        .expect("profile")
        .with_scope(Scope::new(vec!["127.0.0.1".into()], vec![]));
    let pool = BrowserPool::new(1);
    let report = run_dynamic_with_report(
        &pool,
        &profile,
        &format!("{}/input-controls", fixture.origin),
        Duration::from_secs(3),
        SessionId::new(),
        CancellationToken::new(),
    )
    .await
    .expect("dynamic run");
    pool.shutdown().await;
    let requests = fixture.requests.lock().expect("request log");
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.ends_with("/input-click"))
            .count(),
        1,
        "input[type=button] should be clicked exactly once: {requests:?}"
    );
    assert!(
        !requests.iter().any(|r| r.ends_with("/input-post-submit")),
        "input[type=submit] in a POST form must never be clicked (would submit it): {requests:?}"
    );
    assert!(
        report
            .refused_interactions
            .iter()
            .any(|i| i.reason == "non_get_form" || i.reason == "delete"),
        "the POST-form submit control should be recorded as refused: {:?}",
        report.refused_interactions
    );
}

#[path = "dynamic_tests_coverage.rs"]
mod coverage;
