//! Browser egress boundary: validate URL and DNS before opening any destination.
//!
//! The listener is loopback-only, but that alone would let any local
//! process use it as a scope-checked relay. Each proxy instance therefore
//! requires a random per-session token (`Proxy-Authorization: Basic …`);
//! Chromium receives it through CDP `Fetch.authRequired` handling in
//! `dynamic.rs`, never through argv or logs. Requests without the token
//! get `407` before any scope decision or destination contact.
use base64::Engine;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use url::Url;
use webrev_core::{Result, Scope, WebrevError};

use crate::policy::{RefusalLog, RefusalReason};

mod request;

use request::{host, is_invalid_name, parse_request, read_head, Request};

const HEADER_LIMIT: usize = 64 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Per-address connect bound inside the handshake budget, so one
/// blackholed first answer cannot consume the whole budget and
/// starve later validated addresses.
const CONNECT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(300);

pub(crate) struct ScopedEgressProxy {
    address: SocketAddr,
    cancel: CancellationToken,
    task: JoinHandle<()>,
    refused: Arc<Mutex<RefusalLog>>,
    /// Random per-session proxy password (username is [`PROXY_USER`]).
    token: String,
}

/// Username half of the egress proxy credential; the password is random
/// per proxy instance.
pub(crate) const PROXY_USER: &str = "webrev";

impl ScopedEgressProxy {
    pub async fn start(scope: Scope, upstream: Option<&str>) -> Result<Self> {
        let upstream = upstream.map(parse_upstream).transpose()?;
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let cancel = CancellationToken::new();
        let refused = Arc::new(Mutex::new(RefusalLog::default()));
        let token = generate_token();
        let task = tokio::spawn(listen(
            listener,
            scope,
            upstream,
            cancel.clone(),
            Arc::clone(&refused),
            Arc::new(token.clone()),
        ));
        Ok(Self {
            address,
            cancel,
            task,
            refused,
            token,
        })
    }

    #[cfg(test)]
    pub fn address(&self) -> SocketAddr {
        self.address
    }
    pub fn proxy_url(&self) -> String {
        // No credential in the URL: it would land in Chromium's argv.
        format!("http://{}", self.address)
    }

    /// `(username, password)` Chromium must present; handed to the CDP
    /// auth-challenge handler, never logged.
    pub(crate) fn credentials(&self) -> (&'static str, &str) {
        (PROXY_USER, &self.token)
    }

    #[cfg(test)]
    pub(crate) fn auth_header(&self) -> String {
        format!(
            "Proxy-Authorization: Basic {}",
            base64::engine::general_purpose::STANDARD
                .encode(format!("{PROXY_USER}:{}", self.token))
        )
    }
    pub fn take_refusals(&self) -> RefusalLog {
        self.refused
            .lock()
            .map(|mut log| std::mem::take(&mut *log))
            .unwrap_or_default()
    }
}

impl Drop for ScopedEgressProxy {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.task.abort();
    }
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid proxy request")
}

fn parse_upstream(text: &str) -> Result<Url> {
    let url = Url::parse(text).map_err(|_| {
        WebrevError::Config("browser upstream proxy must be an HTTP URL without credentials".into())
    })?;
    if url.scheme() != "http"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(WebrevError::Config(
            "browser upstream proxy must be an HTTP URL without credentials".into(),
        ));
    }
    Ok(url)
}

fn generate_token() -> String {
    use rand::Rng;
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    bytes
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// Constant-time equality for the proxy credential check.
fn credential_matches(presented: &str, expected: &str) -> bool {
    let (a, b) = (presented.as_bytes(), expected.as_bytes());
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        diff |= usize::from(a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0));
    }
    diff == 0
}

/// Whether the request carries exactly the expected `Proxy-Authorization`.
fn authorized(request: &Request, token: &str) -> bool {
    let mut presented = request
        .headers
        .iter()
        .filter(|(name, _)| name == "proxy-authorization");
    let Some((_, value)) = presented.next() else {
        return false;
    };
    if presented.next().is_some() {
        return false;
    }
    let Some(encoded) = value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))
    else {
        return false;
    };
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded.trim()) else {
        return false;
    };
    let expected = format!("{PROXY_USER}:{token}");
    credential_matches(&String::from_utf8_lossy(&decoded), &expected)
}

async fn listen(
    listener: TcpListener,
    scope: Scope,
    upstream: Option<Url>,
    cancel: CancellationToken,
    refused: Arc<Mutex<RefusalLog>>,
    token: Arc<String>,
) {
    let limit = Arc::new(Semaphore::new(64));
    let scope = Arc::new(scope);
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            () = cancel.cancelled() => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => {},
            accepted = listener.accept() => {
                let Ok((client, _)) = accepted else { break };
                let Ok(permit) = Arc::clone(&limit).try_acquire_owned() else { continue };
                let scope = Arc::clone(&scope);
                let refused = Arc::clone(&refused);
                let upstream = upstream.clone();
                let token = Arc::clone(&token);
                connections.spawn(async move {
                    let _permit = permit;
                    let _ = timeout(
                        CONNECTION_TIMEOUT,
                        serve(client, &scope, upstream.as_ref(), &refused, &token),
                    )
                    .await;
                });
            }
        }
    }
    // Dropping JoinSet aborts children, closing all destination/client sockets.
}

/// Every resolved address the scope authorizes, in resolver order. The
/// caller tries each in turn: a dead first answer (stale AAAA, say) must
/// not fail a destination whose later answers are reachable.
async fn destinations(scope: &Scope, url: &Url) -> io::Result<Vec<SocketAddr>> {
    let name = host(url)?;
    let port = url.port_or_known_default().ok_or_else(invalid)?;
    // RFC 6761: `.invalid` never resolves. Answer locally instead of asking the
    // system resolver, whose latency is outside our control (a slow resolver
    // can outlast the client's patience) and which would leak the name.
    if is_invalid_name(name) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "reserved .invalid name",
        ));
    }
    let addresses = lookup_host((name, port)).await?;
    let mut allowed: Vec<SocketAddr> = Vec::new();
    for address in addresses {
        let address = SocketAddr::new(address.ip().to_canonical(), address.port());
        if scope.allows_resolved_ip(name, address.ip()) && !allowed.contains(&address) {
            allowed.push(address);
        }
    }
    if allowed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "destination refused",
        ));
    }
    Ok(allowed)
}

async fn connect_upstream(upstream: &Url) -> io::Result<TcpStream> {
    TcpStream::connect((
        host(upstream)?,
        upstream.port_or_known_default().ok_or_else(invalid)?,
    ))
    .await
}

fn request_head(request: &Request) -> String {
    let mut target = request.url.path().to_owned();
    if let Some(query) = request.url.query() {
        target.push('?');
        target.push_str(query);
    }
    let mut head = format!("{} {target} HTTP/1.1\r\n", request.method);
    for (name, value) in &request.headers {
        if !matches!(
            name.as_str(),
            "connection" | "proxy-connection" | "proxy-authorization"
        ) {
            head.push_str(name);
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        }
    }
    head.push_str(if request.tunnel {
        "connection: Upgrade\r\n\r\n"
    } else {
        "connection: close\r\n\r\n"
    });
    head
}

/// Connect to one validated address, tunnelling through the upstream
/// proxy when configured. Returns the stream plus any bytes the upstream
/// sent ahead of the tunnel payload.
async fn connect_pinned(
    pinned: SocketAddr,
    upstream: Option<&Url>,
) -> io::Result<(TcpStream, Vec<u8>)> {
    let Some(proxy) = upstream else {
        return Ok((TcpStream::connect(pinned).await?, Vec::new()));
    };
    let mut remote = connect_upstream(proxy).await?;
    // Always tunnel to the locally validated IP. Forward-proxy absolute URI
    // rewriting could replace the original Host and break virtual hosting.
    remote
        .write_all(format!("CONNECT {pinned} HTTP/1.1\r\nhost: {pinned}\r\n\r\n").as_bytes())
        .await?;
    let (response, extra) = read_head(&mut remote).await?;
    let status = std::str::from_utf8(&response)
        .map_err(|_| invalid())?
        .split_whitespace()
        .nth(1);
    if status != Some("200") {
        return Err(io::Error::other("upstream CONNECT refused"));
    }
    Ok((remote, extra))
}

/// Try each validated address until one connects. Only connection
/// establishment falls back: once a tunnel/request is committed to the
/// client, a later failure closes the connection instead of replaying
/// the request against another address.
async fn connect_first(
    addresses: &[SocketAddr],
    upstream: Option<&Url>,
) -> io::Result<(TcpStream, Vec<u8>)> {
    let mut last_error = None;
    for address in addresses {
        match timeout(CONNECT_ATTEMPT_TIMEOUT, connect_pinned(*address, upstream)).await {
            Ok(Ok(pair)) => return Ok(pair),
            Ok(Err(error)) => last_error = Some(error),
            Err(_) => {
                last_error = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "destination connect timed out",
                ));
            }
        }
    }
    Err(last_error.unwrap_or_else(|| io::Error::other("no destination address")))
}

async fn establish(
    client: &mut TcpStream,
    request: &Request,
    scope: &Scope,
    upstream: Option<&Url>,
    committed: &AtomicBool,
) -> io::Result<TcpStream> {
    let pinned = destinations(scope, &request.url).await?;
    let (mut remote, early_remote) = connect_first(&pinned, upstream).await?;
    if request.method == "CONNECT" {
        // From here the client owns a tunnel: mark committed *before* the
        // write so even a timeout mid-write cannot make `serve` emit an
        // HTTP error status into the tunnel.
        committed.store(true, Ordering::SeqCst);
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        client.write_all(&early_remote).await?;
    } else {
        if !early_remote.is_empty() {
            return Err(invalid());
        }
        remote.write_all(request_head(request).as_bytes()).await?;
    }
    remote.write_all(&request.extra).await?;
    Ok(remote)
}

async fn serve(
    mut client: TcpStream,
    scope: &Scope,
    upstream: Option<&Url>,
    refused: &Mutex<RefusalLog>,
    token: &str,
) -> io::Result<()> {
    let request = match timeout(HANDSHAKE_TIMEOUT, read_head(&mut client)).await {
        Ok(Ok((head, extra))) => parse_request(&head, extra),
        _ => Err(invalid()),
    };
    let Ok(request) = request else {
        client
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            )
            .await?;
        return Ok(());
    };
    // Authentication first: an unauthenticated local process learns
    // nothing about scope and reaches no destination.
    if !authorized(&request, token) {
        client
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"webrev-egress\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            )
            .await?;
        return Ok(());
    }
    if !scope.allows(request.url.as_str()) {
        if let Ok(mut log) = refused.lock() {
            log.record(
                request.url.as_str(),
                &request.method,
                RefusalReason::OutOfScope,
            );
        }
        client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Ok(());
    }
    let committed = AtomicBool::new(false);
    let remote = timeout(
        HANDSHAKE_TIMEOUT,
        establish(&mut client, &request, scope, upstream, &committed),
    )
    .await;
    let mut remote = match remote {
        Ok(Ok(remote)) => remote,
        // The CONNECT tunnel was already established to the client:
        // writing an HTTP status now would corrupt the tunnel payload.
        // Close cleanly instead.
        _ if committed.load(Ordering::SeqCst) => return Ok(()),
        other => {
            let denied =
                matches!(&other, Ok(Err(error)) if error.kind() == io::ErrorKind::PermissionDenied);
            if denied {
                if let Ok(mut log) = refused.lock() {
                    log.record(
                        request.url.as_str(),
                        &request.method,
                        RefusalReason::OutOfScope,
                    );
                }
            }
            let response: &[u8] = if denied {
                b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            } else {
                b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            };
            client.write_all(response).await?;
            return Ok(());
        }
    };
    if request.tunnel {
        tokio::io::copy_bidirectional(&mut client, &mut remote).await?;
    } else {
        let remaining =
            request.body_len - u64::try_from(request.extra.len()).map_err(|_| invalid())?;
        let (client_read, mut client_write) = client.split();
        let (mut remote_read, mut remote_write) = remote.split();
        let upload = async {
            tokio::io::copy(&mut client_read.take(remaining), &mut remote_write).await?;
            remote_write.shutdown().await
        };
        let download = tokio::io::copy(&mut remote_read, &mut client_write);
        tokio::try_join!(upload, download)?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "egress_proxy_tests.rs"]
mod tests;
