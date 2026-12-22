use super::*;

#[tokio::test]
async fn upstream_is_never_contacted_for_refused_or_unresolvable_destinations() {
    let upstream = listener("127.0.0.1").await;
    let upstream_url = format!("http://{}", upstream.local_addr().unwrap());
    // Name-only scope: the proxy resolves locally first, so a name only the
    // upstream could resolve (reserved .invalid TLD) fails closed with 502
    // instead of being delegated to the upstream.
    let proxy = ScopedEgressProxy::start(
        Scope::new(
            vec!["hidden.invalid".into(), "127.0.0.0/8".into()],
            vec!["127.0.0.9".into()],
        ),
        Some(&upstream_url),
    )
    .await
    .unwrap();
    // `.invalid` is answered locally (RFC 6761), so this never waits on the
    // host resolver and stays well inside `exchange`'s read timeout.
    let started = std::time::Instant::now();
    let unresolved = exchange(&proxy, &get("hidden.invalid:80")).await;
    assert!(unresolved.starts_with(b"HTTP/1.1 502"));
    assert!(started.elapsed() < Duration::from_secs(1));
    for request in [
        get("127.0.0.9:80"),
        get("203.0.113.5:80"),
        "CONNECT 127.0.0.9:443 HTTP/1.1\r\nHost: 127.0.0.9:443\r\n\r\n".to_owned(),
        "CONNECT hidden.invalid:443 HTTP/1.1\r\nHost: hidden.invalid:443\r\n\r\n".to_owned(),
    ] {
        let response = exchange(&proxy, &request).await;
        assert!(
            response.starts_with(b"HTTP/1.1 403") || response.starts_with(b"HTTP/1.1 502"),
            "{request}"
        );
    }
    assert!(silent(&upstream).await);
}

#[test]
fn invalid_names_are_recognised_only_as_a_whole_label() {
    use super::super::is_invalid_name;
    for name in [
        "invalid",
        "hidden.invalid",
        "A.B.INVALID",
        "hidden.invalid.",
    ] {
        assert!(is_invalid_name(name), "{name}");
    }
    for name in [
        "notinvalid",
        "invalid.example",
        "hidden.invalid.example",
        "127.0.0.1",
        "",
    ] {
        assert!(!is_invalid_name(name), "{name}");
    }
}

#[tokio::test]
async fn upstream_connect_receives_ip_never_the_hostname() {
    let upstream = listener("127.0.0.1").await;
    let upstream_url = format!("http://{}", upstream.local_addr().unwrap());
    let relay = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.unwrap();
        let (connect, _) = read_head(&mut stream).await.unwrap();
        let connect = String::from_utf8(connect).unwrap();
        stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            .await
            .unwrap();
        connect
    });
    let proxy = ScopedEgressProxy::start(
        Scope::new(vec!["localhost".into()], vec!["::1".into()]),
        Some(&upstream_url),
    )
    .await
    .unwrap();
    // Upstream refusal is surfaced as 502 and the tunnel is not established.
    let response = exchange(
        &proxy,
        "CONNECT localhost:8443 HTTP/1.1\r\nHost: localhost:8443\r\n\r\n",
    )
    .await;
    assert!(response.starts_with(b"HTTP/1.1 502"));
    let connect = relay.await.unwrap();
    assert!(
        connect.starts_with("CONNECT 127.0.0.1:8443 HTTP/1.1\r\n"),
        "{connect}"
    );
    assert!(!connect.contains("localhost"));
}

/// SEC-13: without the per-session token the proxy is not a relay for
/// other local processes: 407, no destination contact, no scope leak.
/// The correct token (via `exchange`) is accepted by every other test.
#[tokio::test]
async fn unauthenticated_requests_are_refused_before_destination() {
    let target = listener("127.0.0.1").await;
    let address = target.local_addr().unwrap();
    let proxy = ScopedEgressProxy::start(scope(), None).await.unwrap();
    for request in [
        format!("GET http://{address}/ HTTP/1.1\r\nHost: {address}\r\n\r\n"),
        format!(
            "GET http://{address}/ HTTP/1.1\r\nHost: {address}\r\nProxy-Authorization: Basic d2VicmV2Ondyb25n\r\n\r\n"
        ),
        format!("CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\n"),
    ] {
        let response = exchange_raw(proxy.address(), &request).await;
        assert!(
            response.starts_with(b"HTTP/1.1 407"),
            "{}",
            String::from_utf8_lossy(&response)
        );
        assert!(String::from_utf8_lossy(&response).contains("Proxy-Authenticate"));
    }
    assert!(silent(&target).await, "destination must never be contacted");
}

/// BUG-13: a dead first address falls back to the next validated one.
#[tokio::test]
async fn connect_falls_back_to_next_validated_address() {
    let target = listener("127.0.0.1").await;
    let alive = target.local_addr().unwrap();
    // A port nothing listens on.
    let dead_port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dead: SocketAddr = format!("127.0.0.1:{dead_port}").parse().unwrap();
    let (mut stream, early) = super::super::connect_first(&[dead, alive], None)
        .await
        .expect("second address must be tried");
    assert_eq!(early.len(), 0);
    stream.write_all(b"ping").await.unwrap();
    let (mut accepted, _) = target.accept().await.unwrap();
    let mut buf = [0u8; 4];
    accepted.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
    // All addresses dead: the last error surfaces, no panic.
    assert!(super::super::connect_first(&[dead], None).await.is_err());
}
