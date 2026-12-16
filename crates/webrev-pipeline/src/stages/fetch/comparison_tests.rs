use super::{FetchStage, PipelineItem, Stage, StageContext};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use webrev_core::{CrawlerStrategy, Mission, OpsecConfig, Scope};
use webrev_extract::ExtractorRegistry;
use webrev_storage::InMemoryStorage;

#[derive(Debug)]
struct Run {
    emitted: Vec<String>,
    requests: Vec<String>,
    /// Body bytes emitted per path: the body budget is applied before the
    /// item leaves the stage, so this records the cap's actual effect.
    bodies: BTreeMap<String, usize>,
    peak_concurrency: usize,
    elapsed: Duration,
}

/// One real-stage crawl against the loopback fixture.
#[derive(Debug, Clone, Copy)]
struct Crawl {
    strategy: CrawlerStrategy,
    max_pages: usize,
    max_depth: usize,
    max_body_bytes: usize,
    cancel_at_root: bool,
}

impl Crawl {
    /// The comparison fixture's defaults: one level of links, the default
    /// body cap, no cancellation.
    fn pages(strategy: CrawlerStrategy, max_pages: usize) -> Self {
        Self {
            strategy,
            max_pages,
            max_depth: 1,
            max_body_bytes: OpsecConfig::default().max_body_bytes,
            cancel_at_root: false,
        }
    }
}

/// Deterministic fixture bodies. Meaningful markup always comes first and
/// padding after it, so truncation at `max_body_bytes` never hides a link or
/// a script; the per-path target length makes a truncated body identifiable.
fn body_for(path: &str, port: u16) -> String {
    let content = match path {
        "/" => format!(
            "<a href='/a'>a</a><a href='/b'>b</a><a href='/c'>c</a>\
             <a href='/d'>d</a><a href='/a#again'>duplicate</a>\
             <a href='http://localhost:{port}/blocked'>outside scope</a>"
        ),
        "/a" | "/b" => "<script src='/asset.js'></script>".to_owned(),
        _ => String::new(),
    };
    let min_len = match path {
        "/" => 1500,
        "/a" => 300,
        "/b" => 2000,
        "/c" => 40,
        "/d" => 900,
        "/asset.js" => 1200,
        _ => 0,
    };
    let mut body = content;
    if body.len() < min_len {
        body.push_str(&" ".repeat(min_len - body.len()));
    }
    body
}

async fn respond(
    mut socket: TcpStream,
    port: u16,
    observed: mpsc::UnboundedSender<String>,
    cancel_root: Option<CancellationToken>,
) {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") && request.len() < 8192 {
        request.push(socket.read_u8().await.unwrap());
    }
    let request = std::str::from_utf8(&request).unwrap();
    let path = request.split_whitespace().nth(1).unwrap();
    observed.send(path.to_owned()).unwrap();
    if let Some(cancel) = cancel_root.filter(|_| path == "/") {
        cancel.cancel();
    }
    tokio::time::sleep(Duration::from_millis(15)).await;
    let body = body_for(path, port);
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    socket.write_all(response.as_bytes()).await.unwrap();
}

async fn run(crawl: Crawl) -> Run {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let cancel = CancellationToken::new();
    let stop = CancellationToken::new();
    let (observed, mut requests) = mpsc::unbounded_channel();
    let server = {
        let cancel_root = crawl.cancel_at_root.then(|| cancel.clone());
        let stop = stop.clone();
        tokio::spawn(async move {
            let mut workers = JoinSet::new();
            let mut peak = 0;
            loop {
                tokio::select! {
                    biased;
                    result = workers.join_next(), if !workers.is_empty() => {
                        result.unwrap().unwrap();
                    }
                    () = stop.cancelled() => break,
                    connection = listener.accept() => {
                        let (socket, _) = connection.unwrap();
                        workers.spawn(respond(socket, port, observed.clone(), cancel_root.clone()));
                        peak = peak.max(workers.len());
                    }
                }
            }
            while let Some(joined) = workers.join_next().await {
                joined.unwrap();
            }
            peak
        })
    };

    let ctx = StageContext::new(
        Arc::new(Mission::new(
            "scheduler comparison",
            Scope::new(vec!["127.0.0.1".into()], vec![]),
            vec![format!("{origin}/")],
        )),
        Arc::new(OpsecConfig {
            crawler_strategy: crawl.strategy,
            max_pages: crawl.max_pages,
            max_depth: crawl.max_depth,
            max_concurrency: 2,
            max_body_bytes: crawl.max_body_bytes,
            delay_min_ms: 0,
            delay_max_ms: 0,
            ..OpsecConfig::default()
        }),
        Arc::new(ExtractorRegistry::with_defaults()),
        Arc::new(InMemoryStorage::new()),
        cancel,
    );
    let (_, input) = crate::stage::item_channel();
    let (out, mut pipeline) = crate::stage::item_channel();
    let (events, _) = broadcast::channel(16);
    let start = Instant::now();
    tokio::time::timeout(
        Duration::from_secs(5),
        FetchStage::new().run(ctx, input, out, events),
    )
    .await
    .unwrap()
    .unwrap();
    let elapsed = start.elapsed();
    stop.cancel();
    let peak_concurrency = server.await.unwrap();
    let mut emitted = Vec::new();
    let mut bodies = BTreeMap::new();
    while let Ok(PipelineItem::Content {
        url: Some(url),
        body,
        ..
    }) = pipeline.try_recv()
    {
        let path = url.strip_prefix(&origin).unwrap().to_owned();
        bodies.insert(path.clone(), body.len());
        emitted.push(path);
    }
    let mut paths = Vec::new();
    while let Ok(path) = requests.try_recv() {
        paths.push(path);
    }
    Run {
        emitted,
        requests: paths,
        bodies,
        peak_concurrency,
        elapsed,
    }
}

#[tokio::test]
async fn same_fixture_compares_budget_scope_concurrency_and_cancellation() {
    let all = BTreeSet::from(["/", "/a", "/b", "/c", "/d", "/asset.js"]);
    for (strategy, bounded_order) in [
        (CrawlerStrategy::Bfs, ["/", "/a", "/b", "/c", "/d"]),
        (
            CrawlerStrategy::BestFirst,
            ["/", "/a", "/b", "/asset.js", "/c"],
        ),
    ] {
        let bounded = run(Crawl::pages(strategy, 5)).await;
        let full = run(Crawl::pages(strategy, 6)).await;
        let cancelled = run(Crawl {
            cancel_at_root: true,
            ..Crawl::pages(strategy, 6)
        })
        .await;
        assert_eq!(bounded.emitted, bounded_order);
        assert_eq!(cancelled.requests, ["/"]);
        assert_eq!(cancelled.emitted, ["/"]);
        assert_eq!(
            full.requests
                .iter()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            all
        );
        for sample in [&bounded, &full, &cancelled] {
            let observed: BTreeSet<_> = sample.requests.iter().collect();
            assert_eq!(observed.len(), sample.requests.len(), "duplicate request");
            assert_eq!(observed, sample.emitted.iter().collect());
            assert!(sample.peak_concurrency <= 2);
        }
        eprintln!("{strategy:?}: 5/6 resources at budget 5 (asset: {}), 6/6 at budget 6, peak concurrency {}, cancelled at {} request; {:.2?}/{:.2?} bounded/full",
            bounded.emitted.iter().any(|path| path == "/asset.js"),
            bounded.peak_concurrency, cancelled.requests.len(), bounded.elapsed, full.elapsed);
    }
}

#[tokio::test]
async fn shared_page_body_depth_and_concurrency_budgets_are_identical_under_both_strategies() {
    const BODY_CAP: usize = 128;
    let mut bodies_by_strategy = Vec::new();
    for strategy in [CrawlerStrategy::Bfs, CrawlerStrategy::BestFirst] {
        // Tightest page budget: one seed, fetched once, under either
        // strategy. Reordering must not hand either strategy an extra item.
        let tight = run(Crawl::pages(strategy, 1)).await;
        assert_eq!(tight.requests, ["/"]);
        assert_eq!(tight.emitted, ["/"]);

        // Full budget with a small body cap: both strategies fetch the same
        // six resources, and every response is truncated to the same length.
        let full = run(Crawl {
            max_body_bytes: BODY_CAP,
            ..Crawl::pages(strategy, 6)
        })
        .await;
        let observed: BTreeSet<_> = full.requests.iter().collect();
        assert_eq!(observed.len(), full.requests.len(), "duplicate request");
        assert_eq!(observed, full.emitted.iter().collect());
        assert_eq!(observed.len(), 6);
        assert!(full.peak_concurrency <= 2);
        assert_eq!(full.bodies.len(), 6);
        assert!(full.bodies.values().all(|len| *len <= BODY_CAP));
        // Truncation actually happened (not silently ignored), and a short
        // body is left untouched.
        assert_eq!(full.bodies["/"], BODY_CAP);
        assert_eq!(full.bodies["/b"], BODY_CAP);
        assert_eq!(full.bodies["/c"], 40);
        bodies_by_strategy.push(full.bodies);

        // Depth budget: `max_depth` 0 fetches only the seed, even though its
        // (truncated) body still advertises links.
        let seed_only = run(Crawl {
            max_depth: 0,
            max_body_bytes: BODY_CAP,
            ..Crawl::pages(strategy, 6)
        })
        .await;
        assert_eq!(seed_only.requests, ["/"]);
        assert_eq!(seed_only.emitted, ["/"]);
    }
    assert_eq!(
        bodies_by_strategy[0], bodies_by_strategy[1],
        "body budget must not depend on the crawl strategy"
    );
}

/// PERF-4: one slow URL must not freeze the window. With concurrency 2,
/// `/slow` (700 ms) and `/fast` launch together; `/fast`'s child must be
/// requested long before `/slow` answers — under wave fetching the child
/// could only be discovered after the whole wave (slow included) landed.
/// Emission stays in launch-sequence order.
#[tokio::test]
async fn slow_url_does_not_block_fast_urls() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let (observed, mut requests) = mpsc::unbounded_channel::<(String, Instant)>();
    let server = tokio::spawn(async move {
        let mut workers = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                result = workers.join_next(), if !workers.is_empty() => {
                    result.unwrap().unwrap();
                    if workers.is_empty() {
                        // Keep accepting until the test drops us; the
                        // crawl ends when the frontier drains.
                    }
                }
                connection = listener.accept() => {
                    let (mut socket, _) = connection.unwrap();
                    let observed = observed.clone();
                    workers.spawn(async move {
                        let mut request = Vec::new();
                        while !request.ends_with(b"\r\n\r\n") && request.len() < 8192 {
                            request.push(socket.read_u8().await.unwrap());
                        }
                        let request = std::str::from_utf8(&request).unwrap().to_owned();
                        let path = request.split_whitespace().nth(1).unwrap().to_owned();
                        observed.send((path.clone(), Instant::now())).unwrap();
                        let body = match path.as_str() {
                            "/" => "<a href='/slow'>s</a><a href='/fast'>f</a>".to_owned(),
                            "/fast" => "<a href='/child'>c</a>".to_owned(),
                            _ => String::new(),
                        };
                        if path == "/slow" {
                            tokio::time::sleep(Duration::from_millis(700)).await;
                        }
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        socket.write_all(response.as_bytes()).await.unwrap();
                    });
                }
            }
        }
    });

    let ctx = StageContext::new(
        Arc::new(Mission::new(
            "sliding window",
            Scope::new(vec!["127.0.0.1".into()], vec![]),
            vec![format!("{origin}/")],
        )),
        Arc::new(OpsecConfig {
            max_pages: 10,
            max_depth: 2,
            max_concurrency: 2,
            delay_min_ms: 0,
            delay_max_ms: 0,
            ..OpsecConfig::default()
        }),
        Arc::new(ExtractorRegistry::with_defaults()),
        Arc::new(InMemoryStorage::new()),
        CancellationToken::new(),
    );
    let (_, input) = crate::stage::item_channel();
    let (out, mut pipeline) = crate::stage::item_channel();
    let (events, _) = broadcast::channel(16);
    let start = Instant::now();
    tokio::time::timeout(
        Duration::from_secs(5),
        FetchStage::new().run(ctx, input, out, events),
    )
    .await
    .unwrap()
    .unwrap();
    server.abort();

    let mut seen = Vec::new();
    while let Ok((path, at)) = requests.try_recv() {
        seen.push((path, at.duration_since(start)));
    }
    let child_at = seen
        .iter()
        .find(|(path, _)| path == "/child")
        .map(|(_, at)| *at)
        .expect("child requested");
    assert!(
        child_at < Duration::from_millis(400),
        "child of the fast page waited for the slow URL: {seen:?}"
    );
    // Budget unchanged: exactly the four resources, no duplicates.
    assert_eq!(seen.len(), 4, "{seen:?}");
    let mut emitted = Vec::new();
    while let Ok(PipelineItem::Content { url: Some(url), .. }) = pipeline.try_recv() {
        emitted.push(url.strip_prefix(&origin).unwrap().to_owned());
    }
    assert_eq!(emitted, ["/", "/slow", "/fast", "/child"]);
}
