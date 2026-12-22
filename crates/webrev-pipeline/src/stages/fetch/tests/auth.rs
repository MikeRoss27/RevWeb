use super::*;

#[tokio::test]
async fn auth_rides_same_origin_redirect_but_not_cross_origin() {
    // Cross-origin: seed origin redirects to another in-scope origin
    // (localhost vs 127.0.0.1, different port); no credential may follow.
    let (target_port, target) = recording_server(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            .into(),
    );
    let (seed_port, seed_server) = recording_server(format!(
        "HTTP/1.1 302 Found\r\nLocation: http://localhost:{target_port}/landing\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    ));
    let scope = Scope::new(vec!["127.0.0.1".into(), "localhost".into()], vec![]);
    let seed = format!("http://127.0.0.1:{seed_port}/start");
    let opsec = authed_opsec(&seed);
    let client = super::super::request::build_client(&opsec, &scope).unwrap();
    let auth = super::super::request::FetchAuth::new(&opsec, std::slice::from_ref(&seed));
    let page = super::super::request::fetch_with_retry(
        &client,
        &seed,
        1024,
        &scope,
        &auth,
        &tokio_util::sync::CancellationToken::new(),
        &super::super::request::GetBudget::new(10),
        false,
    )
    .await
    .unwrap();
    assert_eq!(page.body, "ok");
    let seed_request = seed_server.join().unwrap();
    assert!(
        seed_request
            .to_ascii_lowercase()
            .contains("authorization: bearer seed-origin-token"),
        "{seed_request}"
    );
    let target_request = target.join().unwrap();
    assert!(
        !target_request
            .to_ascii_lowercase()
            .contains("seed-origin-token"),
        "credential crossed origins: {target_request}"
    );
}

#[tokio::test]
async fn auth_is_not_sent_to_an_unseeded_in_scope_origin() {
    let (port, server) = recording_server(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            .into(),
    );
    let scope = Scope::new(vec!["127.0.0.1".into(), "localhost".into()], vec![]);
    // Operator seeded a different origin than the one fetched.
    let opsec = authed_opsec("https://app.example.com/");
    let client = super::super::request::build_client(&opsec, &scope).unwrap();
    let auth = super::super::request::FetchAuth::new(&opsec, &["https://app.example.com/".into()]);
    super::super::request::fetch_with_retry(
        &client,
        &format!("http://127.0.0.1:{port}/"),
        1024,
        &scope,
        &auth,
        &tokio_util::sync::CancellationToken::new(),
        &super::super::request::GetBudget::new(10),
        false,
    )
    .await
    .unwrap();
    let request = server.join().unwrap();
    assert!(
        !request.to_ascii_lowercase().contains("seed-origin-token"),
        "{request}"
    );
}

#[tokio::test]
async fn out_of_scope_redirect_is_returned_unfollowed() {
    let (port, server) = recording_server(
        "HTTP/1.1 302 Found\r\nLocation: https://evil.example/landing\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .into(),
    );
    let scope = Scope::new(vec!["127.0.0.1".into()], vec![]);
    let client =
        super::super::request::build_client(&webrev_core::OpsecConfig::default(), &scope).unwrap();
    let page = super::super::request::fetch_with_retry(
        &client,
        &format!("http://127.0.0.1:{port}/start"),
        1024,
        &scope,
        &super::super::request::FetchAuth::default(),
        &tokio_util::sync::CancellationToken::new(),
        &super::super::request::GetBudget::new(10),
        false,
    )
    .await
    .unwrap();
    assert!(page
        .headers
        .iter()
        .any(|(n, v)| n == "location" && v.contains("evil.example")));
    server.join().unwrap();
}

#[test]
fn invalid_auth_header_fails_client_build() {
    let scope = Scope::new(vec!["127.0.0.1".into()], vec![]);
    let opsec = webrev_core::OpsecConfig {
        auth: webrev_core::AuthConfig {
            headers: vec![("Bad Name".into(), "v".into())],
            ..webrev_core::AuthConfig::default()
        },
        ..webrev_core::OpsecConfig::default()
    };
    assert!(super::super::request::build_client(&opsec, &scope).is_err());
}

#[tokio::test]
async fn environment_proxy_is_never_inherited() {
    // A bogus env proxy must not affect the crawl client: loopback fetch
    // still goes direct (this is what broke CLI integration tests when the
    // shell exported http_proxy).
    let (port, server) = recording_server(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            .into(),
    );
    std::env::set_var("http_proxy", "http://127.0.0.1:9");
    std::env::set_var("https_proxy", "http://127.0.0.1:9");
    std::env::set_var("HTTP_PROXY", "http://127.0.0.1:9");
    std::env::set_var("HTTPS_PROXY", "http://127.0.0.1:9");
    // No NO_PROXY escape hatch: without `.no_proxy()` this fetch would be
    // sent to the bogus proxy and fail.
    std::env::remove_var("NO_PROXY");
    std::env::remove_var("no_proxy");
    let scope = Scope::new(vec!["127.0.0.1".into()], vec![]);
    let client =
        super::super::request::build_client(&webrev_core::OpsecConfig::default(), &scope).unwrap();
    let result = super::super::request::fetch_with_retry(
        &client,
        &format!("http://127.0.0.1:{port}/"),
        1024,
        &scope,
        &super::super::request::FetchAuth::default(),
        &tokio_util::sync::CancellationToken::new(),
        &super::super::request::GetBudget::new(10),
        false,
    )
    .await;
    std::env::remove_var("http_proxy");
    std::env::remove_var("https_proxy");
    std::env::remove_var("HTTP_PROXY");
    std::env::remove_var("HTTPS_PROXY");
    let page = result.unwrap();
    assert_eq!(page.body, "ok");
    server.join().unwrap();
}
