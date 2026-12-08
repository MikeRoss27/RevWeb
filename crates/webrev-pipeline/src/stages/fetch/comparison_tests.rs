use super::{FetchStage, PipelineItem, Stage, StageContext};
use std::collections::BTreeSet;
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
    peak_concurrency: usize,
    elapsed: Duration,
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
    let body = match path {
        "/" => format!(
            "<a href='/a'>a</a><a href='/b'>b</a><a href='/c'>c</a>\
             <a href='/d'>d</a><a href='/a#again'>duplicate</a>\
             <a href='http://localhost:{port}/blocked'>outside scope</a>"
        ),
        "/a" | "/b" => "<script src='/asset.js'></script>".to_owned(),
        _ => String::new(),
    };
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    socket.write_all(response.as_bytes()).await.unwrap();
}

async fn run(strategy: CrawlerStrategy, max_pages: usize, cancel_at_root: bool) -> Run {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let cancel = CancellationToken::new();
    let stop = CancellationToken::new();
    let (observed, mut requests) = mpsc::unbounded_channel();
    let server = {
        let cancel_root = cancel_at_root.then(|| cancel.clone());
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
            crawler_strategy: strategy,
            max_pages,
            max_depth: 1,
            max_concurrency: 2,
            delay_min_ms: 0,
            delay_max_ms: 0,
            ..OpsecConfig::default()
        }),
        Arc::new(ExtractorRegistry::with_defaults()),
        Arc::new(InMemoryStorage::new()),
        cancel,
    );
    let (_, input) = mpsc::channel(1);
    let (out, mut pipeline) = mpsc::channel(8);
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
    while let Ok(PipelineItem::Content { url: Some(url), .. }) = pipeline.try_recv() {
        emitted.push(url.strip_prefix(&origin).unwrap().to_owned());
    }
    let mut paths = Vec::new();
    while let Ok(path) = requests.try_recv() {
        paths.push(path);
    }
    Run {
        emitted,
        requests: paths,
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
        let bounded = run(strategy, 5, false).await;
        let full = run(strategy, 6, false).await;
        let cancelled = run(strategy, 6, true).await;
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
