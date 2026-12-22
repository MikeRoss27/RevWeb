use super::*;

/// Read one HTTP request head from an accepted socket and return its
/// path. Accepted sockets inherit the listener's non-blocking mode on
/// Windows and BSD (macOS), unlike Linux, so the stream is forced back
/// to blocking first; the read then loops until the header terminator
/// so a request split across packets cannot truncate the path.
fn read_request_path(stream: &mut std::net::TcpStream) -> String {
    use std::io::Read;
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
    String::from_utf8_lossy(&request)
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_owned()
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
    assert_eq!(emitted, [] as [std::string::String; 0]);
}

/// BUG-2 + F4: failed attempts charge the literal GET budget, retries
/// included. The root links to twenty dead paths; with `max_pages = 4`
/// the wire sees exactly four GETs — the root plus the first dead
/// path's three attempts — instead of regenerating the frontier
/// forever (before F4 one slot bought all three attempts, so three
/// distinct dead paths fit).
#[tokio::test]
async fn failed_attempts_consume_the_page_budget() {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let server = std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let path = read_request_path(&mut stream);
                    let _ = tx.send(path.clone());
                    if path == "/" {
                        let links: String = (0..20).fold(String::new(), |mut acc, i| {
                            use std::fmt::Write as _;
                            let _ = write!(acc, "<a href='/dead{i}'>x</a>");
                            acc
                        });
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
    let paths: Vec<String> = rx.try_iter().collect();
    assert_eq!(
        paths.len(),
        4,
        "exactly max_pages GETs on the wire, got {paths:?}"
    );
    assert_eq!(paths[0], "/");
    assert!(
        paths[1..].iter().all(|p| p == &paths[1]),
        "retries of one dead path spend the rest: {paths:?}"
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
        super::super::request::build_client(&webrev_core::OpsecConfig::default(), &scope).unwrap();
    let cancel = tokio_util::sync::CancellationToken::new();
    let canceller = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        canceller.cancel();
    });
    let started = std::time::Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        super::super::request::fetch_with_retry(
            &client,
            &format!("http://127.0.0.1:{port}/"),
            1024,
            &scope,
            &super::super::request::FetchAuth::default(),
            &cancel,
            &super::super::request::GetBudget::new(10),
            false,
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
    use std::io::Write;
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
                    let path = read_request_path(&mut stream);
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
