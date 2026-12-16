use super::discovery::{capture_group1, resolve_url};
use super::request::{is_wasm_response, parse_retry_after, read_bounded, MAX_RETRY_AFTER};
use super::*;
use std::time::Duration;
use webrev_core::Scope;

#[tokio::test]
async fn crawl_client_stops_before_out_of_scope_redirect() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0u8; 512];
        let _ = stream.read(&mut request);
        stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://localhost:9/out\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
    });
    let scope = Scope::new(vec!["127.0.0.1".into()], vec![]);
    let client =
        super::request::build_client(&webrev_core::OpsecConfig::default(), &scope).unwrap();
    let response = client
        .get(format!("http://127.0.0.1:{port}/start"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::FOUND);
    server.join().unwrap();
}

#[test]
fn resolves_and_discovers() {
    let re = Regex::new(r#"(?i)<script[^>]+src\s*=\s*["']([^"']+)["']"#).unwrap();
    let html = r#"<script src="/a.js"></script><script src="b/c.js"></script>"#;
    let srcs = capture_group1(&re, html);
    assert_eq!(srcs, vec!["/a.js", "b/c.js"]);

    let base = "https://ex.com/app/index.html";
    assert_eq!(
        resolve_url(base, "/a.js").as_deref(),
        Some("https://ex.com/a.js")
    );
    assert_eq!(
        resolve_url(base, "b/c.js").as_deref(),
        Some("https://ex.com/app/b/c.js")
    );
    assert_eq!(
        resolve_url(base, "//cdn.net/x.js").as_deref(),
        Some("https://cdn.net/x.js")
    );
    assert_eq!(
        resolve_url(base, "https://y.com/z.js").as_deref(),
        Some("https://y.com/z.js")
    );
    assert_eq!(resolve_url(base, "#frag"), None);
}

#[test]
fn enqueue_respects_scope_and_visited() {
    let scope = Scope::new(vec!["ex.com".into()], vec![]);
    let mut frontier = scheduler::Frontier::new(webrev_core::CrawlerStrategy::Bfs);
    let mut seq = 0u64;
    let mut visited = BTreeSet::new();
    visited.insert("https://ex.com/seen".to_owned());
    let hrefs = vec![
        "/new".to_owned(),
        "/seen".to_owned(),               // already visited
        "https://evil.test/x".to_owned(), // out of scope
        "mailto:a@b".to_owned(),          // filtered by resolve_url
    ];
    enqueue(
        &mut frontier,
        &mut seq,
        &visited,
        &scope,
        "https://ex.com/base",
        &hrefs,
        1,
        0,
        scheduler::ResourceHint::Link,
    );
    let mut urls = Vec::new();
    while let Some(c) = frontier.pop() {
        urls.push(c.url);
    }
    assert_eq!(urls, vec!["https://ex.com/new"]);
}

#[test]
fn kind_detection() {
    assert_eq!(detect_kind("x.js", ""), ContentKind::JavaScript);
    assert_eq!(
        detect_kind("x", "application/javascript"),
        ContentKind::JavaScript
    );
    assert_eq!(detect_kind("x", "text/html"), ContentKind::Html);
    assert_eq!(detect_kind("manifest.json", ""), ContentKind::Json);
    assert_eq!(
        detect_kind("x", "application/manifest+json"),
        ContentKind::Json
    );
    assert_eq!(detect_kind("module.wasm", ""), ContentKind::Wasm);
    assert_eq!(detect_kind("x", "application/wasm"), ContentKind::Wasm);
    // Query string / fragment after the extension must not defeat detection.
    assert_eq!(detect_kind("module.wasm?v=2", ""), ContentKind::Wasm);
}

#[test]
fn wasm_response_detected_by_url_or_content_type() {
    assert!(is_wasm_response("https://x/module.wasm", ""));
    assert!(is_wasm_response("https://x/module.wasm?v=2", ""));
    assert!(is_wasm_response("https://x/endpoint", "application/wasm"));
    assert!(is_wasm_response(
        "https://x/endpoint",
        "Application/Wasm; charset=binary"
    ));
    assert!(!is_wasm_response(
        "https://x/app.js",
        "application/javascript"
    ));
    assert!(!is_wasm_response("https://x/app", "text/html"));
}

/// A `.wasm` response must never go through `resp.text()` — that would
/// lossily re-encode arbitrary binary bytes as UTF-8, corrupting the module.
/// This exercises the exact branch `fetch_with_retry` takes: build a response
/// carrying bytes that are not valid UTF-8, confirm `is_wasm_response` routes
/// it to the binary path, and confirm `resp.bytes()` returns them unchanged.
/// A response under the cap is read in full, byte for byte.
#[tokio::test]
async fn read_bounded_passes_through_a_response_under_the_cap() {
    let raw = b"hello world".to_vec();
    let resp = reqwest::Response::from(http::Response::builder().body(raw.clone()).unwrap());
    let (bytes, truncated) = read_bounded(resp, 1024).await.unwrap();
    assert_eq!(bytes, raw);
    assert!(!truncated);
}

/// A response past the cap is truncated to exactly `max_body_bytes`, not
/// read to completion -- the crawl's unbounded-memory gap this closes.
#[tokio::test]
async fn read_bounded_truncates_a_response_past_the_cap() {
    let raw = vec![b'x'; 10_000];
    let resp = reqwest::Response::from(http::Response::builder().body(raw).unwrap());
    let (bytes, truncated) = read_bounded(resp, 100).await.unwrap();
    assert_eq!(bytes.len(), 100);
    assert!(truncated);
}

/// A text body past the cap still decodes (lossily, as `Response::text()`
/// itself falls back to whenever no explicit non-UTF-8 charset is declared)
/// rather than erroring, so extraction still runs on the leading bytes kept.
#[tokio::test]
async fn fetch_with_retry_truncates_instead_of_erroring() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let body = "A".repeat(10_000);
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0u8; 512];
        let _ = stream.read(&mut request);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).unwrap();
    });
    let scope = Scope::new(vec!["127.0.0.1".into()], vec![]);
    let client =
        super::request::build_client(&webrev_core::OpsecConfig::default(), &scope).unwrap();
    let (_, _, text, _, _) = super::request::fetch_with_retry(
        &client,
        &format!("http://127.0.0.1:{port}/big"),
        100,
        &scope,
        &super::request::FetchAuth::default(),
        &tokio_util::sync::CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(text.len(), 100);
    server.join().unwrap();
}

#[tokio::test]
async fn wasm_bytes_are_preserved_not_lossily_decoded() {
    // 0xFF is not valid UTF-8 on its own; a `.text()` read would replace it
    // with U+FFFD, silently corrupting the module.
    let raw: Vec<u8> = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00, 0xFF, 0xFE];
    let builder = http::Response::builder()
        .status(200)
        .header("content-type", "application/wasm");
    let resp = reqwest::Response::from(builder.body(raw.clone()).unwrap());

    assert!(is_wasm_response(
        "https://x/module.wasm",
        resp.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    ));

    let bytes = resp.bytes().await.expect("read body as bytes");
    assert_eq!(bytes.to_vec(), raw, "bytes must round-trip exactly");
}

#[test]
fn retry_after_parses_seconds_and_caps_the_wait() {
    let resp = |header: Option<&str>| {
        let mut builder = http::Response::builder().status(429);
        if let Some(v) = header {
            builder = builder.header("retry-after", v);
        }
        reqwest::Response::from(builder.body(Vec::<u8>::new()).unwrap())
    };
    assert_eq!(
        parse_retry_after(&resp(Some("5"))),
        Some(Duration::from_secs(5))
    );
    // Longer than the cap: clamped.
    assert_eq!(
        parse_retry_after(&resp(Some("3600"))),
        Some(MAX_RETRY_AFTER)
    );
    // Missing or non-numeric (HTTP-date form): no delay extracted, caller
    // falls back to its own exponential backoff.
    assert_eq!(parse_retry_after(&resp(None)), None);
    assert_eq!(
        parse_retry_after(&resp(Some("Wed, 21 Oct 2026 07:28:00 GMT"))),
        None
    );
}

#[test]
fn discovers_manifest_link_and_sw_registration() {
    let manifest_re =
        Regex::new(r#"(?i)<link[^>]+rel\s*=\s*["']manifest["'][^>]*href\s*=\s*["']([^"']+)["']"#)
            .unwrap();
    let sw_re = Regex::new(r#"(?i)serviceWorker\s*\.\s*register\s*\(\s*["']([^"']+)["']"#).unwrap();
    let html = r#"<link rel="manifest" href="/manifest.json">
        <script>navigator.serviceWorker.register('/sw.js');</script>"#;
    assert_eq!(capture_group1(&manifest_re, html), vec!["/manifest.json"]);
    assert_eq!(capture_group1(&sw_re, html), vec!["/sw.js"]);
}

/// One-shot HTTP server recording the request head it received.
fn recording_server(response: String) -> (u16, std::thread::JoinHandle<String>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            let n = stream.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            request.extend_from_slice(&buf[..n]);
            if request.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        stream.write_all(response.as_bytes()).unwrap();
        String::from_utf8_lossy(&request).into_owned()
    });
    (port, server)
}

fn authed_opsec(seed: &str) -> webrev_core::OpsecConfig {
    webrev_core::OpsecConfig {
        auth: webrev_core::AuthConfig {
            bearer: Some("seed-origin-token".into()),
            ..webrev_core::AuthConfig::default()
        },
        auth_origins: webrev_core::auth_origins_from_seeds(&[seed.to_owned()]),
        ..webrev_core::OpsecConfig::default()
    }
}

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
    let client = super::request::build_client(&opsec, &scope).unwrap();
    let auth = super::request::FetchAuth::new(&opsec, std::slice::from_ref(&seed));
    let (_, _, body, _, _) = super::request::fetch_with_retry(
        &client,
        &seed,
        1024,
        &scope,
        &auth,
        &tokio_util::sync::CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(body, "ok");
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
    let client = super::request::build_client(&opsec, &scope).unwrap();
    let auth = super::request::FetchAuth::new(&opsec, &["https://app.example.com/".into()]);
    super::request::fetch_with_retry(
        &client,
        &format!("http://127.0.0.1:{port}/"),
        1024,
        &scope,
        &auth,
        &tokio_util::sync::CancellationToken::new(),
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
        super::request::build_client(&webrev_core::OpsecConfig::default(), &scope).unwrap();
    let (_, headers, _, _, _) = super::request::fetch_with_retry(
        &client,
        &format!("http://127.0.0.1:{port}/start"),
        1024,
        &scope,
        &super::request::FetchAuth::default(),
        &tokio_util::sync::CancellationToken::new(),
    )
    .await
    .unwrap();
    assert!(headers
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
    assert!(super::request::build_client(&opsec, &scope).is_err());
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
        super::request::build_client(&webrev_core::OpsecConfig::default(), &scope).unwrap();
    let result = super::request::fetch_with_retry(
        &client,
        &format!("http://127.0.0.1:{port}/"),
        1024,
        &scope,
        &super::request::FetchAuth::default(),
        &tokio_util::sync::CancellationToken::new(),
    )
    .await;
    std::env::remove_var("http_proxy");
    std::env::remove_var("https_proxy");
    std::env::remove_var("HTTP_PROXY");
    std::env::remove_var("HTTPS_PROXY");
    let (_, _, body, _, _) = result.unwrap();
    assert_eq!(body, "ok");
    server.join().unwrap();
}

/// Build a fetch-stage context against `seeds` with a hard page budget.
fn fetch_ctx(
    seeds: Vec<String>,
    max_pages: usize,
    cancel: tokio_util::sync::CancellationToken,
) -> StageContext {
    StageContext::new(
        std::sync::Arc::new(webrev_core::Mission::new(
            "fetch-test",
            Scope::new(vec!["127.0.0.1".into()], vec![]),
            seeds,
        )),
        std::sync::Arc::new(webrev_core::OpsecConfig {
            max_pages,
            max_depth: 2,
            max_concurrency: 1,
            delay_min_ms: 0,
            delay_max_ms: 0,
            ..webrev_core::OpsecConfig::default()
        }),
        std::sync::Arc::new(webrev_extract::ExtractorRegistry::new()),
        std::sync::Arc::new(webrev_storage::InMemoryStorage::new()),
        cancel,
    )
}

async fn run_fetch_stage(ctx: StageContext) -> (webrev_core::Result<()>, Vec<String>) {
    let (_, input) = crate::stage::item_channel();
    let (out, mut rx) = crate::stage::item_channel();
    let (events, _) = tokio::sync::broadcast::channel(16);
    let result = FetchStage::new().run(ctx, input, out, events).await;
    let mut urls = Vec::new();
    while let Some(PipelineItem::Content { url: Some(url), .. }) = rx.recv().await {
        urls.push(url);
    }
    (result, urls)
}

/// BUG-1: a seed that cannot be fetched at all is a stage error (zero
/// coverage), never a clean empty crawl.
#[tokio::test]
async fn unreachable_seed_is_zero_coverage_error() {
    // Bind then drop to get a port nothing listens on.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let ctx = fetch_ctx(
        vec![format!("http://127.0.0.1:{port}/")],
        10,
        tokio_util::sync::CancellationToken::new(),
    );
    let (result, emitted) = run_fetch_stage(ctx).await;
    let err = result.expect_err("zero coverage must error");
    assert!(err.to_string().contains("no resources fetched"), "{err}");
    assert!(emitted.is_empty());
}

/// BUG-2: failed attempts charge the page budget. The root links to twenty
/// dead paths; with `max_pages = 4` the crawl must stop after the root
/// plus three failures instead of regenerating the frontier forever.
#[tokio::test]
async fn failed_attempts_consume_the_page_budget() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let server = std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut request = [0u8; 1024];
                    let n = stream.read(&mut request).unwrap_or(0);
                    let text = String::from_utf8_lossy(&request[..n]).into_owned();
                    let path = text.split_whitespace().nth(1).unwrap_or("/").to_owned();
                    let _ = tx.send(path.clone());
                    if path == "/" {
                        let links: String = (0..20)
                            .map(|i| format!("<a href='/dead{i}'>x</a>"))
                            .collect();
                        let body = format!("<html>{links}</html>");
                        let _ = stream.write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                            .as_bytes(),
                        );
                    }
                    // Dead paths: drop the socket without a response.
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    let ctx = fetch_ctx(
        vec![format!("http://127.0.0.1:{port}/")],
        4,
        tokio_util::sync::CancellationToken::new(),
    );
    let (result, emitted) = tokio::time::timeout(Duration::from_secs(8), run_fetch_stage(ctx))
        .await
        .expect("crawl must stop at the attempt budget");
    result.expect("partial coverage (root fetched) stays Ok");
    assert_eq!(emitted.len(), 1);
    let mut paths: Vec<String> = rx.try_iter().collect();
    paths.sort();
    paths.dedup();
    assert_eq!(
        paths.len(),
        4,
        "root + 3 failed attempts = budget 4, got {paths:?}"
    );
    drop(server);
}

/// BUG-6: cancellation cuts a long `Retry-After` wait instead of riding
/// it out (30s here).
#[tokio::test]
async fn cancellation_cuts_retry_after_wait() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut request = [0u8; 512];
            let _ = stream.read(&mut request);
            let _ = stream.write_all(
                b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    });
    let scope = Scope::new(vec!["127.0.0.1".into()], vec![]);
    let client =
        super::request::build_client(&webrev_core::OpsecConfig::default(), &scope).unwrap();
    let cancel = tokio_util::sync::CancellationToken::new();
    let canceller = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        canceller.cancel();
    });
    let started = std::time::Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        super::request::fetch_with_retry(
            &client,
            &format!("http://127.0.0.1:{port}/"),
            1024,
            &scope,
            &super::request::FetchAuth::default(),
            &cancel,
        ),
    )
    .await
    .expect("cancellation must not wait out Retry-After");
    assert!(result.is_err());
    assert!(started.elapsed() < Duration::from_secs(5));
    let _ = server.join();
}

/// Routing HTTP server for TECH-8: serves `routes` (path → (content-type,
/// body), body may contain `{port}`), records every requested path, and
/// stops after `expected` requests or a deadline. Unknown paths 404.
fn routing_server(
    routes: Vec<(String, String, String)>,
    expected: usize,
) -> (u16, std::sync::mpsc::Receiver<String>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut served = 0usize;
        while served < expected && std::time::Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut request = [0u8; 2048];
                    let n = stream.read(&mut request).unwrap_or(0);
                    let text = String::from_utf8_lossy(&request[..n]).into_owned();
                    let path = text.split_whitespace().nth(1).unwrap_or("/").to_owned();
                    let _ = tx.send(path.clone());
                    served += 1;
                    let route = routes.iter().find(|(p, _, _)| *p == path);
                    let (status, ctype, body) = match route {
                        Some((_, ctype, body)) => (
                            "200 OK",
                            ctype.clone(),
                            body.replace("{port}", &port.to_string()),
                        ),
                        None => ("404 Not Found", "text/html".to_owned(), "nope".to_owned()),
                    };
                    let _ = stream.write_all(
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (port, rx)
}

fn fetch_ctx_tuned(
    seeds: Vec<String>,
    max_pages: usize,
    known_files: bool,
    max_asset_depth: usize,
) -> StageContext {
    StageContext::new(
        std::sync::Arc::new(webrev_core::Mission::new(
            "fetch-tech8",
            Scope::new(vec!["127.0.0.1".into()], vec![]),
            seeds,
        )),
        std::sync::Arc::new(webrev_core::OpsecConfig {
            max_pages,
            max_depth: 2,
            max_concurrency: 1,
            delay_min_ms: 0,
            delay_max_ms: 0,
            known_files,
            max_asset_depth,
            ..webrev_core::OpsecConfig::default()
        }),
        std::sync::Arc::new(webrev_extract::ExtractorRegistry::new()),
        std::sync::Arc::new(webrev_storage::InMemoryStorage::new()),
        tokio_util::sync::CancellationToken::new(),
    )
}

/// TECH-8: a chunk only referenced from inside a bundle (dynamic import
/// string) is fetched and emitted; an out-of-scope chunk reference is
/// never requested; duplicate spellings cost one request.
#[tokio::test]
async fn js_chunk_discovered_in_bundle_is_fetched_once_in_scope_only() {
    let routes = vec![
        (
            "/".to_owned(),
            "text/html".to_owned(),
            "<script src=\"/main.js\"></script><script src=\"/main.js#v2\"></script>".to_owned(),
        ),
        (
            "/main.js".to_owned(),
            "application/javascript".to_owned(),
            "import(\"./chunk.js\"); import(\"http://localhost:{port}/evil.js\"); \
             const m={\"1\":\"chunk.js\"};"
                .to_owned(),
        ),
        (
            "/chunk.js".to_owned(),
            "application/javascript".to_owned(),
            "export const x = location.hash;".to_owned(),
        ),
    ];
    let (port, rx) = routing_server(routes, 3);
    let ctx = fetch_ctx_tuned(vec![format!("http://127.0.0.1:{port}/")], 20, false, 3);
    let (result, emitted) = run_fetch_stage(ctx).await;
    result.expect("crawl ok");
    let paths: Vec<String> = rx.try_iter().collect();
    assert_eq!(
        paths.iter().filter(|p| *p == "/main.js").count(),
        1,
        "duplicate spelling fetched once: {paths:?}"
    );
    assert!(paths.contains(&"/chunk.js".to_owned()), "{paths:?}");
    assert!(
        !paths.iter().any(|p| p.contains("evil")),
        "out-of-scope chunk must not be requested: {paths:?}"
    );
    assert!(
        emitted.iter().any(|u| u.ends_with("/chunk.js")),
        "chunk emitted downstream for extraction: {emitted:?}"
    );
}

/// TECH-8: the asset-depth bound and the page budget both stop a chunk
/// chain; known-files stay off unless opted in.
#[tokio::test]
async fn asset_depth_budget_and_known_files_opt_in() {
    let routes = vec![
        (
            "/".to_owned(),
            "text/html".to_owned(),
            "<script src=\"/a.js\"></script>".to_owned(),
        ),
        (
            "/a.js".to_owned(),
            "application/javascript".to_owned(),
            "import(\"./b.js\")".to_owned(),
        ),
        (
            "/b.js".to_owned(),
            "application/javascript".to_owned(),
            "import(\"./c.js\")".to_owned(),
        ),
        (
            "/c.js".to_owned(),
            "application/javascript".to_owned(),
            "export {}".to_owned(),
        ),
        (
            "/robots.txt".to_owned(),
            "text/plain".to_owned(),
            "User-agent: *".to_owned(),
        ),
    ];
    // max_asset_depth 1: page script a.js (level 1) fetched, its chunk
    // b.js (level 2) not; known-files off: no robots.txt.
    let (port, rx) = routing_server(routes.clone(), 2);
    let ctx = fetch_ctx_tuned(vec![format!("http://127.0.0.1:{port}/")], 20, false, 1);
    let (result, _) = run_fetch_stage(ctx).await;
    result.expect("crawl ok");
    let paths: Vec<String> = rx.try_iter().collect();
    assert_eq!(paths, ["/", "/a.js"], "{paths:?}");

    // Known-files on + generous depth: robots.txt joins, chain drains,
    // still inside max_pages.
    let (port, rx) = routing_server(routes, 8);
    let ctx = fetch_ctx_tuned(vec![format!("http://127.0.0.1:{port}/")], 20, true, 3);
    let (result, _) = run_fetch_stage(ctx).await;
    result.expect("crawl ok");
    let paths: Vec<String> = rx.try_iter().collect();
    for expected in [
        "/",
        "/a.js",
        "/b.js",
        "/c.js",
        "/robots.txt",
        "/sitemap.xml",
    ] {
        assert!(
            paths.contains(&expected.to_owned()),
            "{expected} in {paths:?}"
        );
    }
    assert!(paths.len() <= 8, "known-files bounded: {paths:?}");
}
