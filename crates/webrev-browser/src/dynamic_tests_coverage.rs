use super::*;
use futures::StreamExt;

#[tokio::test]
#[ignore = "requires a local Chromium/Chrome installation"]
async fn active_interaction_covers_every_control_across_passes_without_repeats() {
    // More buttons than MAX_CLICKS_PER_PASS (10): proves the active-interaction
    // driver advances past the first pass's worth of controls instead of
    // re-clicking the same ones every pass for the whole dwell while the rest
    // are never reached.
    let fixture = LocalBrowserFixture::start();
    let profile = BrowserProfile::from_opsec(&OpsecConfig::default())
        .expect("profile")
        .with_scope(Scope::new(vec!["127.0.0.1".into()], vec![]));
    let pool = BrowserPool::new(1);
    run_dynamic_with_report(
        &pool,
        &profile,
        &format!("{}/many-buttons", fixture.origin),
        Duration::from_secs(8),
        SessionId::new(),
        CancellationToken::new(),
    )
    .await
    .expect("dynamic run");
    pool.shutdown().await;
    let requests = fixture.requests.lock().expect("request log");
    for i in 0..12 {
        let path = format!("/btn-{i}");
        let hits = requests.iter().filter(|r| r.ends_with(&path)).count();
        assert_eq!(
            hits, 1,
            "{path} should be clicked exactly once: {requests:?}"
        );
    }
}

/// A diagnostic of actual handshake egress, independent of findings filtering.
/// The fixture responds HTTP 200, so this records attempted upgrades rather than
/// an established WebSocket connection. All listeners are local loopback.
#[tokio::test]
#[ignore = "requires Chromium; diagnostic of WebSocket scope interception"]
async fn websocket_scope_blocks_egress() {
    let fixture = LocalBrowserFixture::start();
    let profile = BrowserProfile::from_opsec(&OpsecConfig::default())
        .expect("profile")
        .with_scope(Scope::new(vec!["127.0.0.1".into()], vec![]));
    let pool = BrowserPool::new(1);
    let report = run_dynamic_with_report(
        &pool,
        &profile,
        &format!("{}/websocket-probe", fixture.origin),
        Duration::from_secs(2),
        SessionId::new(),
        CancellationToken::new(),
    )
    .await
    .expect("diagnostic capture");
    pool.shutdown().await;
    let requests = fixture.requests.lock().expect("request log");
    assert!(
        requests
            .iter()
            .any(|request| request == "GET /probe-executed"),
        "page scripts must execute"
    );
    assert!(
        requests
            .iter()
            .any(|request| request == "UPGRADE /ws-in-scope"),
        "in-scope WS control must reach loopback server"
    );
    let escaped = requests
        .iter()
        .any(|request| request == "UPGRADE /ws-out-of-scope");
    let refused = report
        .refused_requests
        .iter()
        // A ws:// handshake through an HTTP proxy is a CONNECT to host:port, so
        // the refusal carries the out-of-scope authority but not the path.
        .filter(|request| request.url.contains("127.0.0.2"))
        .count();
    let filtered_endpoint_count = report
        .findings
        .iter()
        .filter(|finding| {
            finding
                .url
                .as_deref()
                .is_some_and(|url| url.ends_with("/ws-out-of-scope"))
        })
        .count();
    println!("websocket scope diagnostic: out_of_scope_handshake_received={escaped}; interception_refusals={refused}; exported_out_of_scope_endpoints={filtered_endpoint_count}");
    println!("loopback request evidence: {requests:?}");
    assert!(
        !escaped,
        "scoped egress proxy must refuse the out-of-scope handshake before TCP egress"
    );
    assert!(refused > 0, "refused WS intent must remain in coverage");
    assert_eq!(filtered_endpoint_count, 0);
}

#[tokio::test]
#[ignore = "requires Chromium; tests a candidate WebSocket network guard"]
async fn diagnostic_websocket_cdp_block_patterns() {
    use chromiumoxide::cdp::browser_protocol::network::{BlockPattern, SetBlockedUrLsParams};
    let fixture = LocalBrowserFixture::start();
    let profile = BrowserProfile::from_opsec(&OpsecConfig::default())
        .expect("profile")
        .with_scope(Scope::new(
            vec!["127.0.0.1".into(), "127.0.0.2".into()],
            vec![],
        ));
    let pool = BrowserPool::new(1);
    let browser = pool.acquire(&profile).await.expect("browser");
    let page = browser.new_page("about:blank").await.expect("page");
    let mut paused = page
        .event_listener::<EventRequestPaused>()
        .await
        .expect("request listener");
    let intercept_page = page.clone();
    let interceptor = tokio::spawn(async move {
        while let Some(event) = paused.next().await {
            if intercept_page
                .execute(ContinueRequestParams::new(event.request_id.clone()))
                .await
                .is_err()
            {
                break;
            }
        }
    });
    page.execute(EnableParams::default())
        .await
        .expect("enable network");
    page.execute(
        SetBlockedUrLsParams::builder()
            .url_patterns([
                BlockPattern::new("ws://*:*/*", true),
                BlockPattern::new("wss://*:*/*", true),
                BlockPattern::new("http://127.0.0.1:*/probe-executed", true),
            ])
            .build(),
    )
    .await
    .expect("install WS network block patterns");
    let cancel = CancellationToken::new();
    with_timeout(
        &cancel,
        page.goto(format!("{}/websocket-probe", fixture.origin)),
    )
    .await
    .expect("probe navigation");
    tokio::time::sleep(Duration::from_secs(2)).await;
    interceptor.abort();
    drop(page);
    drop(browser);
    pool.shutdown().await;
    let requests = fixture.requests.lock().expect("request log");
    println!("CDP ws/wss catch-all guard loopback evidence: {requests:?}");
    assert!(
        requests
            .iter()
            .any(|request| request == "GET /probe-control"),
        "page scripts must execute"
    );
    assert!(
        !requests
            .iter()
            .any(|request| request == "GET /probe-executed"),
        "HTTP block control must be blocked by Network.setBlockedURLs"
    );
    let escaped = requests
        .iter()
        .any(|request| request == "UPGRADE /ws-out-of-scope");
    println!("CDP candidate ws_out_of_scope_handshake_received={escaped}; this is diagnostic, not a scope guarantee");
}

#[test]
fn browser_auth_headers_only_merge_for_the_seeded_origin() {
    let origins = vec!["https://app.example.com:443".to_owned()];
    let auth = vec![("Authorization".to_owned(), "Bearer tok".to_owned())];
    let original = serde_json::json!({"Accept": "text/html", "authorization": "Bearer page"});
    let merged = auth_continue_headers(&origins, &auth, "https://app.example.com/api", &original)
        .expect("seeded origin receives auth");
    assert!(merged
        .iter()
        .any(|h| h.name == "Accept" && h.value == "text/html"));
    assert!(merged
        .iter()
        .any(|h| h.name == "Authorization" && h.value == "Bearer tok"));
    assert!(!merged.iter().any(|h| h.value == "Bearer page"));
    // Sibling subdomain and downgrade: continue untouched, no credentials.
    for url in [
        "https://api.example.com/api",
        "http://app.example.com/api",
        "https://app.example.com:8443/api",
    ] {
        assert!(
            auth_continue_headers(&origins, &auth, url, &original).is_none(),
            "{url}"
        );
    }
}

/// SEC-9: `ObserveOnly` closes targets it cannot intercept; Explore and
/// the main target are untouched.
#[test]
fn observe_only_closes_uninterceptable_targets() {
    for target_type in [
        "page",
        "tab",
        "iframe",
        "worker",
        "service_worker",
        "shared_worker",
        "webview",
        "auction_worklet",
    ] {
        assert!(should_close_target(
            InteractionPolicy::ObserveOnly,
            target_type,
            false
        ));
        assert!(!should_close_target(
            InteractionPolicy::Explore,
            target_type,
            false
        ));
    }
    assert!(!should_close_target(
        InteractionPolicy::ObserveOnly,
        "page",
        true
    ));
    assert!(!should_close_target(
        InteractionPolicy::ObserveOnly,
        "browser",
        false
    ));
}

/// TECH-5/9: canary probes confirm a vulnerable page dynamically
/// (fragment, `postMessage`, form-fill and query vectors), a safe page
/// stays clean, and `ObserveOnly` gets no active injection without the
/// explicit opt-in.
#[tokio::test]
#[ignore = "requires a local Chromium/Chrome installation"]
async fn dom_invader_confirms_vulnerable_page_not_safe_one() {
    let fixture = LocalBrowserFixture::start();
    let scope = Scope::new(vec!["127.0.0.1".into()], vec![]);
    let pool = BrowserPool::new(1);
    let run = |path: &'static str, policy: InteractionPolicy, opt_in: Option<bool>| {
        let profile = BrowserProfile::from_opsec(&OpsecConfig::default())
            .expect("profile")
            .with_scope(scope.clone())
            .with_interaction_policy(policy);
        let profile = match opt_in {
            Some(enabled) => profile.with_dom_invader(enabled),
            None => profile,
        };
        let url = format!("{}{path}", fixture.origin);
        let pool = &pool;
        async move {
            run_dynamic_with_report(
                pool,
                &profile,
                &url,
                Duration::from_secs(2),
                SessionId::new(),
                CancellationToken::new(),
            )
            .await
            .expect("dynamic run")
        }
    };

    let vuln = run("/domxss-vuln", InteractionPolicy::Explore, None).await;
    let confirmed: Vec<&str> = vuln
        .findings
        .iter()
        .filter(|f| f.detectors.iter().any(|d| d == "dom-invader-lite"))
        .map(|f| f.value.as_str())
        .collect();
    for vector in ["fragment", "postmessage", "form", "query"] {
        assert!(
            confirmed.iter().any(|value| value.contains(vector)),
            "missing {vector} confirmation: {confirmed:?}"
        );
    }
    assert!(vuln.dom_invader.enabled);
    assert!(vuln.dom_invader.forms_filled >= 1);
    assert!(vuln
        .findings
        .iter()
        .filter(|f| f.detectors.iter().any(|d| d == "dom-invader-lite"))
        .all(
            |f| f.status == webrev_core::FindingStatus::Confirmed && f.confidence_score == Some(98)
        ),);

    let safe = run("/domxss-safe", InteractionPolicy::Explore, None).await;
    assert!(
        !safe
            .findings
            .iter()
            .any(|f| f.detectors.iter().any(|d| d == "dom-invader-lite")),
        "safe page must not confirm: {:?}",
        safe.findings
    );

    let observed = run("/domxss-vuln", InteractionPolicy::ObserveOnly, None).await;
    assert!(!observed.dom_invader.enabled);
    assert_eq!(observed.dom_invader.probes_run.len(), 0);
    assert!(
        !observed
            .findings
            .iter()
            .any(|f| f.detectors.iter().any(|d| d == "dom-invader-lite")),
        "ObserveOnly without opt-in must not inject"
    );

    let opted_in = run("/domxss-vuln", InteractionPolicy::ObserveOnly, Some(true)).await;
    assert!(opted_in.dom_invader.enabled);
    assert!(
        opted_in
            .findings
            .iter()
            .any(|f| f.detectors.iter().any(|d| d == "dom-invader-lite")),
        "explicit opt-in confirms even in ObserveOnly"
    );
    pool.shutdown().await;
}
