use super::*;

/// Routing server for the destructive-guard / GET-budget tests: serves
/// `routes` (path → (status line, extra headers, content type, body)),
/// records `(path, carried_authorization)` for every request, and stops
/// after `expected` requests or a deadline. Unknown paths 404.
#[allow(clippy::type_complexity)]
fn guard_server(
    routes: Vec<(
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        String,
    )>,
    expected: usize,
) -> (u16, std::sync::mpsc::Receiver<(String, bool)>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel::<(String, bool)>();
    std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut served = 0usize;
        while served < expected && std::time::Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut request = Vec::new();
                    let mut buf = [0u8; 1024];
                    while request.len() < 8192 && !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => request.extend_from_slice(&buf[..n]),
                        }
                    }
                    let head = String::from_utf8_lossy(&request).into_owned();
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
                    let authed = head
                        .to_ascii_lowercase()
                        .contains("authorization: bearer seed-origin-token");
                    let _ = tx.send((path.clone(), authed));
                    served += 1;
                    let route = routes.iter().find(|(p, ..)| *p == path);
                    let (status, extra, ctype, body) = match route {
                        Some((_, status, extra, ctype, body)) => {
                            (*status, *extra, *ctype, body.clone())
                        }
                        None => ("404 Not Found", "", "text/html", "nope".to_owned()),
                    };
                    let _ = stream.write_all(
                        format!(
                            "HTTP/1.1 {status}\r\n{extra}Content-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

fn hits(rx: &std::sync::mpsc::Receiver<(String, bool)>) -> Vec<(String, bool)> {
    rx.try_iter().collect()
}

/// F2: an in-scope 302 to a state-changing path must not be followed —
/// the destructive guard that refuses crawl links applies to redirect
/// destinations too, auth included. The redirect response itself is
/// still emitted (coverage is partial, not silently clean).
#[tokio::test]
async fn destructive_redirect_is_not_followed_with_auth() {
    let routes = vec![
        (
            "/start",
            "302 Found",
            "Location: /logout\r\n",
            "text/html",
            String::new(),
        ),
        (
            "/logout",
            "200 OK",
            "",
            "text/html",
            "<html>bye</html>".to_owned(),
        ),
    ];
    let (port, rx) = guard_server(routes, 2);
    let seed = format!("http://127.0.0.1:{port}/start");
    let ctx = StageContext::new(
        std::sync::Arc::new(webrev_core::Mission::new(
            "fetch-guard",
            Scope::new(vec!["127.0.0.1".into()], vec![]),
            vec![seed.clone()],
        )),
        std::sync::Arc::new(webrev_core::OpsecConfig {
            max_pages: 10,
            max_depth: 2,
            max_concurrency: 1,
            delay_min_ms: 0,
            delay_max_ms: 0,
            ..authed_opsec(&seed)
        }),
        std::sync::Arc::new(webrev_extract::ExtractorRegistry::new()),
        std::sync::Arc::new(webrev_storage::InMemoryStorage::new()),
        tokio_util::sync::CancellationToken::new(),
    );
    let (result, emitted) = run_fetch_stage(ctx).await;
    result.expect("partial coverage stays Ok");
    assert_eq!(emitted.len(), 1, "redirect response emitted: {emitted:?}");
    assert_eq!(
        hits(&rx),
        [("/start".to_owned(), true)],
        "auth was armed on /start and /logout was never requested"
    );
}

/// F2 guard must not break ordinary redirects.
#[tokio::test]
async fn healthy_redirect_is_still_followed() {
    let routes = vec![
        (
            "/",
            "302 Found",
            "Location: /home\r\n",
            "text/html",
            String::new(),
        ),
        (
            "/home",
            "200 OK",
            "",
            "text/html",
            "<html>home</html>".to_owned(),
        ),
    ];
    let (port, rx) = guard_server(routes, 2);
    let ctx = fetch_ctx(
        vec![format!("http://127.0.0.1:{port}/")],
        10,
        tokio_util::sync::CancellationToken::new(),
    );
    let (result, emitted) = run_fetch_stage(ctx).await;
    result.expect("crawl ok");
    assert_eq!(emitted.len(), 1);
    let paths: Vec<String> = hits(&rx).into_iter().map(|(p, _)| p).collect();
    assert_eq!(paths, ["/", "/home"]);
}

/// F2: a `sourceMappingURL` resolving to a state-changing path is not
/// fetched, even though it is in scope.
#[tokio::test]
async fn destructive_sourcemap_is_not_fetched() {
    let routes = vec![
        (
            "/main.js",
            "200 OK",
            "",
            "application/javascript",
            "x();\n//# sourceMappingURL=/account/delete\n".to_owned(),
        ),
        (
            "/account/delete",
            "200 OK",
            "",
            "application/json",
            "{}".to_owned(),
        ),
    ];
    let (port, rx) = guard_server(routes, 2);
    let ctx = fetch_ctx(
        vec![format!("http://127.0.0.1:{port}/main.js")],
        10,
        tokio_util::sync::CancellationToken::new(),
    );
    let (result, emitted) = run_fetch_stage(ctx).await;
    result.expect("crawl ok");
    assert_eq!(emitted.len(), 1, "only the script itself: {emitted:?}");
    let paths: Vec<String> = hits(&rx).into_iter().map(|(p, _)| p).collect();
    assert_eq!(paths, ["/main.js"], "destructive map never requested");
}

/// F2 guard must not break ordinary external source maps.
#[tokio::test]
async fn healthy_sourcemap_is_still_fetched() {
    let routes = vec![
        (
            "/main.js",
            "200 OK",
            "",
            "application/javascript",
            "x();\n//# sourceMappingURL=/main.js.map\n".to_owned(),
        ),
        (
            "/main.js.map",
            "200 OK",
            "",
            "application/json",
            r#"{"version":3,"sources":["orig.ts"],"sourcesContent":["const x = 1;"]}"#.to_owned(),
        ),
    ];
    let (port, rx) = guard_server(routes, 2);
    let ctx = fetch_ctx(
        vec![format!("http://127.0.0.1:{port}/main.js")],
        10,
        tokio_util::sync::CancellationToken::new(),
    );
    let (result, emitted) = run_fetch_stage(ctx).await;
    result.expect("crawl ok");
    assert_eq!(emitted.len(), 2, "script + recovered source: {emitted:?}");
    let paths: Vec<String> = hits(&rx).into_iter().map(|(p, _)| p).collect();
    assert_eq!(paths, ["/main.js", "/main.js.map"]);
}

/// F4: `max_pages` is a literal wire-GET budget. A redirect chain
/// spends one unit per hop: with `max_pages = 3` the chain
/// `/ → /r1 → /r2 → /r3` stops after three GETs and `/r3` is never
/// requested (before: one slot bought up to 3 attempts × 6 GETs).
#[tokio::test]
async fn max_pages_is_a_literal_get_budget_across_redirects() {
    let routes = vec![
        (
            "/",
            "302 Found",
            "Location: /r1\r\n",
            "text/html",
            String::new(),
        ),
        (
            "/r1",
            "302 Found",
            "Location: /r2\r\n",
            "text/html",
            String::new(),
        ),
        (
            "/r2",
            "302 Found",
            "Location: /r3\r\n",
            "text/html",
            String::new(),
        ),
        (
            "/r3",
            "200 OK",
            "",
            "text/html",
            "<html>end</html>".to_owned(),
        ),
    ];
    let (port, rx) = guard_server(routes, 4);
    let ctx = fetch_ctx(
        vec![format!("http://127.0.0.1:{port}/")],
        3,
        tokio_util::sync::CancellationToken::new(),
    );
    let (result, emitted) = run_fetch_stage(ctx).await;
    result.expect("partial coverage stays Ok");
    assert_eq!(emitted.len(), 1);
    let paths: Vec<String> = hits(&rx).into_iter().map(|(p, _)| p).collect();
    assert_eq!(paths, ["/", "/r1", "/r2"], "exactly max_pages GETs");
}

/// F4: retries spend the same literal budget. A permanently-503 URL
/// with `max_pages = 2` is requested exactly twice; the last response
/// is still emitted instead of erroring.
#[tokio::test]
async fn max_pages_is_a_literal_get_budget_across_retries() {
    let routes = vec![(
        "/flaky",
        "503 Service Unavailable",
        "Retry-After: 0\r\n",
        "text/html",
        "<html>busy</html>".to_owned(),
    )];
    let (port, rx) = guard_server(routes, 3);
    let ctx = fetch_ctx(
        vec![format!("http://127.0.0.1:{port}/flaky")],
        2,
        tokio_util::sync::CancellationToken::new(),
    );
    let (result, emitted) = run_fetch_stage(ctx).await;
    result.expect("last 503 response is emitted, not an error");
    assert_eq!(emitted.len(), 1);
    let paths: Vec<String> = hits(&rx).into_iter().map(|(p, _)| p).collect();
    assert_eq!(paths, ["/flaky", "/flaky"], "exactly max_pages GETs");
}

/// F4: redirect hop + source-map fetch + recovered source share the
/// one literal budget. `max_pages = 3` buys `/main.js`, the hop to
/// `/bundle.js` and the map fetch; the recovered source no longer
/// fits and is not emitted (before: the hop was free, so it fit).
#[tokio::test]
async fn max_pages_budget_covers_hops_sourcemap_and_sources() {
    let routes = vec![
        (
            "/main.js",
            "302 Found",
            "Location: /bundle.js\r\n",
            "application/javascript",
            String::new(),
        ),
        (
            "/bundle.js",
            "200 OK",
            "",
            "application/javascript",
            "x();\n//# sourceMappingURL=/bundle.js.map\n".to_owned(),
        ),
        (
            "/bundle.js.map",
            "200 OK",
            "",
            "application/json",
            r#"{"version":3,"sources":["orig.ts"],"sourcesContent":["const x = 1;"]}"#.to_owned(),
        ),
    ];
    let (port, rx) = guard_server(routes, 3);
    let ctx = fetch_ctx(
        vec![format!("http://127.0.0.1:{port}/main.js")],
        3,
        tokio_util::sync::CancellationToken::new(),
    );
    let (result, emitted) = run_fetch_stage(ctx).await;
    result.expect("crawl ok");
    let paths: Vec<String> = hits(&rx).into_iter().map(|(p, _)| p).collect();
    assert_eq!(paths, ["/main.js", "/bundle.js", "/bundle.js.map"]);
    assert_eq!(
        emitted.len(),
        1,
        "recovered source exceeds the literal budget: {emitted:?}"
    );
}

/// F2, second hop: the guard judges every hop, not just the first
/// redirect out of the seed.
#[tokio::test]
async fn destructive_second_redirect_hop_is_not_followed() {
    let routes = vec![
        (
            "/a",
            "302 Found",
            "Location: /b\r\n",
            "text/html",
            String::new(),
        ),
        (
            "/b",
            "302 Found",
            "Location: /account/delete?id=3\r\n",
            "text/html",
            String::new(),
        ),
        (
            "/account/delete?id=3",
            "200 OK",
            "",
            "text/html",
            "<html>gone</html>".to_owned(),
        ),
    ];
    let (port, rx) = guard_server(routes, 3);
    let ctx = fetch_ctx(
        vec![format!("http://127.0.0.1:{port}/a")],
        10,
        tokio_util::sync::CancellationToken::new(),
    );
    let (result, emitted) = run_fetch_stage(ctx).await;
    result.expect("partial coverage stays Ok");
    assert_eq!(emitted.len(), 1);
    let paths: Vec<String> = hits(&rx).into_iter().map(|(p, _)| p).collect();
    assert_eq!(paths, ["/a", "/b"], "destructive hop never requested");
}

/// F2 through the source-map lane: a healthy map URL that redirects
/// to a state-changing path is refused at the hop, same as any crawl
/// redirect.
#[tokio::test]
async fn sourcemap_redirect_to_destructive_is_not_followed() {
    let routes = vec![
        (
            "/main.js",
            "200 OK",
            "",
            "application/javascript",
            "x();\n//# sourceMappingURL=/main.js.map\n".to_owned(),
        ),
        (
            "/main.js.map",
            "302 Found",
            "Location: /account/delete\r\n",
            "application/json",
            String::new(),
        ),
        (
            "/account/delete",
            "200 OK",
            "",
            "application/json",
            "{}".to_owned(),
        ),
    ];
    let (port, rx) = guard_server(routes, 3);
    let ctx = fetch_ctx(
        vec![format!("http://127.0.0.1:{port}/main.js")],
        10,
        tokio_util::sync::CancellationToken::new(),
    );
    let (result, emitted) = run_fetch_stage(ctx).await;
    result.expect("crawl ok");
    assert_eq!(emitted.len(), 1, "no recovered sources: {emitted:?}");
    let paths: Vec<String> = hits(&rx).into_iter().map(|(p, _)| p).collect();
    assert_eq!(paths, ["/main.js", "/main.js.map"]);
}

/// F4 unit: the budget admits exactly `limit` acquisitions, then
/// fails closed.
#[test]
fn get_budget_admits_exactly_the_limit() {
    let budget = super::super::request::GetBudget::new(3);
    assert_eq!(budget.remaining(), 3);
    assert!(budget.try_acquire());
    assert!(budget.try_acquire());
    assert!(budget.try_acquire());
    assert!(!budget.try_acquire());
    assert_eq!(budget.remaining(), 0);
    assert!(!super::super::request::GetBudget::new(0).try_acquire());
}
