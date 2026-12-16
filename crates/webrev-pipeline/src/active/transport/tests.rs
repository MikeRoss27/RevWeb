use super::*;

#[test]
fn observation_keeps_url_and_excerpt_raw_but_truncated() {
    let response = ProbeResponse {
        url: "https://t.test/a?token=url-secret-value".into(),
        method: "GET",
        status: reqwest::StatusCode::OK,
        headers: reqwest::header::HeaderMap::new(),
        bytes: Vec::new(),
        authenticated: false,
    };
    let body = r#"{"apiKey":"abcdef0123456789xyz","name":"visible"}"#;
    let observation = response.observation("probe", body);
    assert!(observation.excerpt.contains("abcdef0123456789xyz"));
    assert!(observation.excerpt.contains("visible"));
    assert!(observation.url.contains("url-secret-value"));

    let long = "x".repeat(1000);
    assert_eq!(response.observation("probe", &long).excerpt.len(), 256);
}

/// Regression for the gap tracked in `goal.md` (Étape 4, "secret coupé
/// par la troncature à 256 caractères d'un extrait de sonde"): a
/// credential-shaped value that straddles the excerpt limit used to be
/// stored as a readable half-value, and `Sanitizer::scrub` (used by
/// `--redact`) can need the whole shape of a token to recognise it (a
/// JWT's three dot-separated parts, in this case), so the fragment slid
/// through unmasked. The fix must drop such a run whole instead of
/// slicing it, for every cut point that actually lands inside it.
#[test]
fn a_token_straddling_the_excerpt_limit_is_dropped_whole_not_split() {
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6ImFkbWluIn0.c2lnbmF0dXJlYmxvYmJsb2JibG9iYmxvYmJsb2I";
    let sanitizer = webrev_core::Sanitizer::with_default_patterns();
    let response = ProbeResponse {
        url: "https://x.test/r".into(),
        method: "GET",
        status: reqwest::StatusCode::OK,
        headers: reqwest::header::HeaderMap::new(),
        bytes: Vec::new(),
        authenticated: false,
    };
    let mut covered_a_straddling_cut = false;
    for pad_len in 100..220 {
        let pad = "a".repeat(pad_len);
        // "v" is not a name any of Sanitizer's key-name patterns
        // recognise, so only the JWT's own three-part structure could
        // have caught it -- exactly what a mid-token cut breaks.
        let body = format!(r#"{{"pad":"{pad}","link":"https://x.test/r?v={jwt}"}}"#);
        let naive: String = body.chars().take(EXCERPT_LIMIT).collect();
        let naive_ends_mid_jwt = (1..jwt.len()).any(|n| naive.ends_with(&jwt[..n]));
        if !naive_ends_mid_jwt {
            continue;
        }
        covered_a_straddling_cut = true;
        let observation = response.observation("probe", &body);
        let scrubbed = sanitizer.scrub(&observation.excerpt);
        let leaked = (MIN_PROTECTED_RUN..jwt.len()).find(|&n| scrubbed.contains(&jwt[..n]));
        assert!(
            leaked.is_none(),
            "pad_len={pad_len} leaked {:?} in {scrubbed:?}",
            leaked.map(|n| &jwt[..n])
        );
    }
    assert!(
        covered_a_straddling_cut,
        "no pad length landed the naive cut inside the JWT; test is not exercising the bug"
    );
}

/// An ordinary excerpt that happens to end exactly on a short,
/// non-secret run of word characters is unaffected: nothing retreats
/// just because the boundary falls inside a run of letters.
#[test]
fn a_short_ordinary_run_at_the_boundary_is_not_retreated() {
    let response = ProbeResponse {
        url: "https://t.test/a".into(),
        method: "GET",
        status: reqwest::StatusCode::OK,
        headers: reqwest::header::HeaderMap::new(),
        bytes: Vec::new(),
        authenticated: false,
    };
    // 250 filler characters then a 10-character word straddling the
    // 256-character limit: too short to be secret-shaped, so the cut
    // stays at the naive boundary.
    let body = format!(r#"{}"readability""#, "x".repeat(250));
    let observation = response.observation("probe", &body);
    assert_eq!(observation.excerpt.chars().count(), 256);
}

#[tokio::test]
async fn scope_refusal_is_recorded_without_counting_a_negative_test() {
    let opsec = OpsecConfig::default();
    let scope = Scope::new(vec!["allowed.example".into()], vec![]);
    let client = ProbeClient::new(&opsec, &scope, CancellationToken::new()).unwrap();

    assert!(client
        .get("http://outside.invalid/", true, None)
        .await
        .is_none());
    client.record_check("test_check", 0);

    let coverage = client.coverage();
    assert_eq!(coverage.out_of_scope, 1);
    let check = &coverage.checks["test_check"];
    assert_eq!(check.scope_refused, 1);
    assert_eq!(check.negative, 0);
    assert_eq!(check.not_executed, 1);
    assert_eq!(coverage.requests, 0);
}
#[test]
fn mission_auth_only_rides_to_the_seeded_origin() {
    let opsec = OpsecConfig {
        auth: AuthConfig {
            bearer: Some("tok".into()),
            ..AuthConfig::default()
        },
        auth_origins: vec!["https://app.example.com:443".into()],
        ..OpsecConfig::default()
    };
    let scope = Scope::new(vec!["example.com".into()], vec![]);
    let client = ProbeClient::new(&opsec, &scope, CancellationToken::new()).unwrap();
    assert!(client
        .mission_headers("https://app.example.com/api", true)
        .is_some_and(|h| !h.is_empty()));
    // Sibling subdomain, downgrade, other port, anonymous control.
    assert!(client
        .mission_headers("https://api.example.com/api", true)
        .is_none());
    assert!(client
        .mission_headers("http://app.example.com/api", true)
        .is_none());
    assert!(client
        .mission_headers("https://app.example.com:8443/api", true)
        .is_none());
    assert!(client
        .mission_headers("https://app.example.com/api", false)
        .is_none());
}

/// PERF-5: concurrent probes respect `max_concurrency` on the wire
/// and the opsec delay as a *global* start spacing (not a serial
/// per-request sleep, not multiplied away by parallelism).
#[tokio::test]
async fn concurrency_bounded_and_pacing_is_global() {
    use std::sync::atomic::AtomicUsize as Counter;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let in_flight = std::sync::Arc::new(Counter::new(0));
    let peak = std::sync::Arc::new(Counter::new(0));
    let starts = std::sync::Arc::new(Mutex::new(Vec::new()));
    let server = {
        let in_flight = in_flight.clone();
        let peak = peak.clone();
        let starts = starts.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let in_flight = in_flight.clone();
                let peak = peak.clone();
                let starts = starts.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = socket.read(&mut buf).await;
                    let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    starts.lock().unwrap().push(Instant::now());
                    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        })
    };
    let opsec = OpsecConfig {
        max_concurrency: 2,
        delay_min_ms: 50,
        delay_max_ms: 50,
        ..OpsecConfig::default()
    };
    let scope = Scope::new(vec!["127.0.0.1".into()], vec![]);
    let client = ProbeClient::new(&opsec, &scope, CancellationToken::new()).unwrap();
    let url = format!("http://127.0.0.1:{port}/x");
    let started = Instant::now();
    let results = futures::future::join_all((0..6).map(|_| client.get(&url, false, None))).await;
    let elapsed = started.elapsed();
    server.abort();
    assert!(results.iter().all(Option::is_some));
    assert!(
        peak.load(Ordering::SeqCst) <= 2,
        "peak {}",
        peak.load(Ordering::SeqCst)
    );
    assert!(peak.load(Ordering::SeqCst) >= 2, "never overlapped");
    let mut starts = starts.lock().unwrap().clone();
    starts.sort();
    assert_eq!(starts.len(), 6);
    for pair in starts.windows(2) {
        assert!(
            pair[1].duration_since(pair[0]) >= std::time::Duration::from_millis(40),
            "starts not globally paced: {starts:?}"
        );
    }
    // Serial pacing+latency would be ~6*(50+120)=1020ms.
    assert!(
        elapsed < std::time::Duration::from_millis(900),
        "elapsed {elapsed:?}"
    );
}
