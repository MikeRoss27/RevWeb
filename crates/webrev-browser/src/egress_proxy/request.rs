//! Proxy request-head parsing and host canonicalisation: the strict
//! grammar a client request must satisfy before any scope decision or
//! destination contact (see the parent module).

use super::{invalid, HEADER_LIMIT};
use std::io;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use url::Url;

pub(super) struct Request {
    pub(super) method: String,
    pub(super) url: Url,
    pub(super) headers: Vec<(String, String)>,
    pub(super) extra: Vec<u8>,
    pub(super) tunnel: bool,
    pub(super) body_len: u64,
}

pub(super) async fn read_head(client: &mut TcpStream) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut bytes = Vec::new();
    loop {
        if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
            if end + 4 > HEADER_LIMIT {
                return Err(invalid());
            }
            let extra = bytes.split_off(end + 4);
            return Ok((bytes, extra));
        }
        if bytes.len() >= HEADER_LIMIT {
            return Err(invalid());
        }
        let mut chunk = [0u8; 4096];
        let count = client.read(&mut chunk).await?;
        if count == 0 {
            return Err(invalid());
        }
        bytes.extend_from_slice(&chunk[..count]);
    }
}

fn token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

pub(super) fn parse_request(head: &[u8], extra: Vec<u8>) -> io::Result<Request> {
    let text = std::str::from_utf8(head).map_err(|_| invalid())?;
    let mut lines = text
        .strip_suffix("\r\n\r\n")
        .ok_or_else(invalid)?
        .split("\r\n");
    let mut parts = lines.next().ok_or_else(invalid)?.split(' ');
    let method = parts.next().ok_or_else(invalid)?;
    let target = parts.next().ok_or_else(invalid)?;
    let version = parts.next().ok_or_else(invalid)?;
    if !token(method)
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        || parts.next().is_some()
        || target.bytes().any(|b| b <= b' ' || b == 127 || b == b'\\')
    {
        return Err(invalid());
    }
    let connect = method == "CONNECT";
    if connect
        && (target.contains(['/', '?', '#', '@'])
            || !target
                .rsplit_once(':')
                .is_some_and(|(_, port)| port.parse::<u16>().is_ok_and(|p| p != 0)))
    {
        return Err(invalid());
    }
    let mut url = Url::parse(&if connect {
        format!("https://{target}/")
    } else {
        target.to_owned()
    })
    .map_err(|_| invalid())?;
    normalize_host(&mut url)?;
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || (!connect && !matches!(url.scheme(), "http" | "ws"))
    {
        return Err(invalid());
    }
    let mut headers = Vec::new();
    let mut host = None;
    let mut body_len = None;
    let mut upgrade = false;
    let mut upgrade_connection = false;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or_else(invalid)?;
        if !token(name) || value.bytes().any(|b| (b < 32 && b != b'\t') || b == 127) {
            return Err(invalid());
        }
        let name = name.to_ascii_lowercase();
        let value = value.trim().to_owned();
        match name.as_str() {
            "host" => {
                if host.replace(value.clone()).is_some() {
                    return Err(invalid());
                }
            }
            "transfer-encoding" => return Err(invalid()),
            "content-length" => {
                if body_len.is_some() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(invalid());
                }
                body_len = Some(value.parse::<u64>().map_err(|_| invalid())?);
            }
            "upgrade" => {
                if value != "websocket" || upgrade {
                    return Err(invalid());
                }
                upgrade = true;
            }
            "connection" => {
                upgrade_connection |= value
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("upgrade"));
            }
            _ => {}
        }
        headers.push((name, value));
    }
    let host = host.ok_or_else(invalid)?;
    if host.contains(['/', '?', '#', '@', '\\']) {
        return Err(invalid());
    }
    let mut host_url = Url::parse(&format!("{}://{host}/", url.scheme())).map_err(|_| invalid())?;
    normalize_host(&mut host_url)?;
    if host_url.host_str() != url.host_str()
        || host_url.port_or_known_default() != url.port_or_known_default()
    {
        return Err(invalid());
    }
    if upgrade != upgrade_connection || ((connect || upgrade) && body_len.unwrap_or(0) != 0) {
        return Err(invalid());
    }
    if !connect
        && !upgrade
        && u64::try_from(extra.len()).unwrap_or(u64::MAX) > body_len.unwrap_or(0)
    {
        return Err(invalid());
    }
    Ok(Request {
        method: method.to_owned(),
        url,
        headers,
        extra,
        tunnel: connect || upgrade,
        body_len: body_len.unwrap_or(0),
    })
}

/// Canonical host form so scope rules see one spelling per destination:
/// a trailing dot (`example.test.`) is dropped, and an IPv4-mapped IPv6
/// literal (`[::ffff:127.0.0.1]`, which Linux connects to IPv4 loopback) is
/// rewritten to its IPv4 form. Without this, hostname/CIDR exclusions written
/// for `example.test` or `127.0.0.0/8` would not match those spellings.
fn normalize_host(url: &mut Url) -> io::Result<()> {
    match url.host() {
        Some(url::Host::Domain(name)) => {
            let trimmed = name.trim_end_matches('.');
            if trimmed.is_empty() {
                return Err(invalid());
            }
            if trimmed.len() != name.len() {
                let trimmed = trimmed.to_owned();
                url.set_host(Some(&trimmed)).map_err(|_| invalid())?;
            }
        }
        Some(url::Host::Ipv6(address)) => {
            let canonical = address.to_canonical();
            if canonical != std::net::IpAddr::V6(address) {
                url.set_ip_host(canonical).map_err(|()| invalid())?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn host(url: &Url) -> io::Result<&str> {
    Ok(url.host_str().ok_or_else(invalid)?.trim_matches(['[', ']']))
}

pub(super) fn is_invalid_name(name: &str) -> bool {
    let name = name.trim_end_matches('.');
    name.eq_ignore_ascii_case("invalid")
        || name
            .len()
            .checked_sub(".invalid".len())
            .and_then(|start| name.get(start..))
            .is_some_and(|tail| tail.eq_ignore_ascii_case(".invalid"))
}
