use crate::model::endpoint::EndpointScope;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use url::Url;

/// The authorization boundary for a mission: which hosts may be touched.
///
/// A target is in scope when its host matches an included hostname suffix or
/// IP network and no exclusion matches. Hostname suffixes (`api.example.com`
/// matches `example.com`) and IP/CIDR rules share the serialized string lists
/// for compatibility with existing mission reports.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

impl Scope {
    #[must_use]
    pub fn new(include: Vec<String>, exclude: Vec<String>) -> Self {
        Self { include, exclude }
    }

    /// Canonical host of an absolute URL, parsed with the WHATWG URL parser
    /// (the same parser `reqwest`/Chromium use), so the scope gate and the
    /// eventual fetch can never disagree about which host a URL names.
    /// Decimal/hex/octal IPv4 spellings (`http://2130706433/`,
    /// `http://0x7f000001/`), backslash separators
    /// (`https://evil.example\@cible.example/` names `evil.example`),
    /// percent-encoded and IDNA hosts are all normalized here; a trailing
    /// dot is dropped and IPv4-mapped IPv6 is canonicalized. Returns `None`
    /// for anything that is not an absolute URL with a host.
    #[must_use]
    pub fn host_of(url: &str) -> Option<String> {
        let parsed = Url::parse(url).ok()?;
        Self::canonical_host(&parsed)
    }

    /// Canonical host string for an already-parsed URL (see [`Self::host_of`]).
    #[must_use]
    pub fn canonical_host(url: &Url) -> Option<String> {
        match url.host()? {
            url::Host::Domain(name) => {
                let name = name.trim_end_matches('.');
                (!name.is_empty()).then(|| name.to_ascii_lowercase())
            }
            url::Host::Ipv4(address) => Some(address.to_string()),
            url::Host::Ipv6(address) => Some(address.to_canonical().to_string()),
        }
    }

    /// Parse `url` the way the fetcher will and return it only when it is a
    /// fetchable, unambiguous target: HTTP(S)/WS(S) scheme, a host, and no
    /// userinfo. Userinfo is refused rather than normalized: it is the
    /// classic scope-confusion vector (`https://cible.example@evil.example/`)
    /// and `reqwest` would turn it into a `Basic` credential for whatever
    /// host actually receives the request.
    #[must_use]
    pub fn canonical_url(url: &str) -> Option<Url> {
        let parsed = Url::parse(url).ok()?;
        if !matches!(parsed.scheme(), "http" | "https" | "ws" | "wss")
            || parsed.host().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return None;
        }
        Some(parsed)
    }

    /// Canonical form of a scope rule / bare hostname, using the same
    /// WHATWG host parser as target URLs. Without this, an exclusion
    /// written `münchen.example.com`, `%63ible.example.com`, `0x7f.1`
    /// or `[::1]` named a different string than the canonical target
    /// host and silently failed to exclude it. Rules carrying a port,
    /// userinfo, path or wildcard are refused (`None`, never match)
    /// rather than silently widened to the bare host.
    fn canonical_rule(rule: &str) -> Option<String> {
        let rule = rule.trim_end_matches('.');
        if rule.is_empty() {
            return None;
        }
        if let Some(inner) = rule.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            return inner
                .parse::<IpAddr>()
                .ok()
                .map(|address| address.to_canonical().to_string());
        }
        if let Ok(address) = rule.parse::<IpAddr>() {
            return Some(address.to_canonical().to_string());
        }
        if rule
            .bytes()
            .any(|b| matches!(b, b'/' | b'\\' | b'@' | b':' | b'?' | b'#' | b'*') || b <= b' ')
        {
            return None;
        }
        let parsed = Url::parse(&format!("https://{rule}/")).ok()?;
        Self::canonical_host(&parsed)
    }

    fn host_matches(host: &str, pattern: &str) -> bool {
        if let Ok(network) = pattern.trim_end_matches('.').parse::<IpNet>() {
            return Self::canonical_rule(host)
                .and_then(|host| host.parse::<IpAddr>().ok())
                .is_some_and(|address| {
                    let address = address.to_canonical();
                    // An IPv4-mapped IPv6 network (`::ffff:127.0.0.0/120`)
                    // must still match the canonical IPv4 host.
                    network.contains(&address)
                        || matches!(address, IpAddr::V4(v4)
                            if network.contains(&IpAddr::V6(v4.to_ipv6_mapped())))
                });
        }
        let (Some(host), Some(pattern)) =
            (Self::canonical_rule(host), Self::canonical_rule(pattern))
        else {
            return false;
        };
        if host.parse::<IpAddr>().is_ok() || pattern.parse::<IpAddr>().is_ok() {
            return host == pattern;
        }
        host == pattern || host.ends_with(&format!(".{pattern}"))
    }

    fn is_network_rule(rule: &str) -> bool {
        rule.trim_end_matches('.').parse::<IpNet>().is_ok()
    }

    fn host_rule_matches(host: &str, rule: &str) -> bool {
        !Self::is_network_rule(rule) && Self::host_matches(host, rule)
    }

    fn has_network_include(&self) -> bool {
        self.include.iter().any(|rule| Self::is_network_rule(rule))
    }

    fn has_address_exclude(&self) -> bool {
        self.exclude.iter().any(|rule| {
            Self::is_network_rule(rule)
                || Self::canonical_rule(rule).is_some_and(|rule| rule.parse::<IpAddr>().is_ok())
        })
    }

    /// Addresses that must never be reached merely because a public hostname
    /// in scope resolved to them (DNS rebinding / metadata SSRF): loopback,
    /// private, link-local (incl. 169.254.169.254), CGNAT, unspecified,
    /// multicast, broadcast and the IPv6 equivalents.
    fn is_non_public(address: IpAddr) -> bool {
        match address.to_canonical() {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    // 100.64.0.0/10 CGNAT shared address space.
                    || (v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]))
                    // 192.0.0.0/24 + 198.18.0.0/15 benchmarking/special.
                    || (v4.octets()[0] == 192 && v4.octets()[1] == 0 && v4.octets()[2] == 0)
                    || (v4.octets()[0] == 198 && (18..20).contains(&v4.octets()[1]))
                    || v4.octets()[0] == 0
                    || v4.octets()[0] >= 240
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || v6.is_unique_local()
                    || v6.is_unicast_link_local()
            }
        }
    }

    /// Whether a hostname rule itself names a local/lab target, so resolving
    /// it to a non-public address is the operator's explicit intent
    /// (`localhost`, `*.localhost`, mDNS `*.local`, home-lab suffixes).
    /// A public name in scope gets no such pass.
    fn rule_is_explicitly_local(rule: &str) -> bool {
        const LOCAL_SUFFIXES: [&str; 6] =
            ["localhost", "local", "lan", "home", "home.arpa", "internal"];
        let rule = Self::canonical_rule(rule)
            .unwrap_or_else(|| rule.trim_end_matches('.').to_ascii_lowercase());
        if rule.parse::<IpAddr>().is_ok() || rule.parse::<IpNet>().is_ok() {
            return true;
        }
        LOCAL_SUFFIXES
            .iter()
            .any(|suffix| rule == *suffix || rule.ends_with(&format!(".{suffix}")))
    }

    fn allows_host_without_resolution(&self, host: &str) -> bool {
        let is_ip = host.parse::<IpAddr>().is_ok();
        let matches = |rule: &str| {
            if is_ip {
                Self::host_matches(host, rule)
            } else {
                Self::host_rule_matches(host, rule)
            }
        };
        !self.exclude.iter().any(|rule| matches(rule))
            && self.include.iter().any(|rule| matches(rule))
    }

    /// URL-level gate. The URL is canonicalized with the WHATWG parser
    /// first (see [`Self::canonical_url`]): userinfo, non-HTTP(S)/WS(S)
    /// schemes and unparseable spellings are refused, and the host judged
    /// here is exactly the host the fetcher will connect to. A CIDR entry
    /// permits literal IP URLs and allows a hostname to proceed to DNS
    /// validation; the resolver must still filter every resulting address
    /// through [`allows_resolved_ip`](Self::allows_resolved_ip).
    ///
    /// Scope rules name hosts, not ports: authorizing a host authorizes its
    /// services (multi-port recon on an authorized host is the point of the
    /// tool). Credentials are the sensitive part and are bound separately to
    /// the exact seed origins, so another port never receives auth.
    #[must_use]
    pub fn allows(&self, url: &str) -> bool {
        let Some(parsed) = Self::canonical_url(url) else {
            return false;
        };
        let Some(host) = Self::canonical_host(&parsed) else {
            return false;
        };
        self.allows_host_without_resolution(&host)
            || (host.parse::<IpAddr>().is_err()
                && self.has_network_include()
                && !self
                    .exclude
                    .iter()
                    .any(|rule| Self::host_rule_matches(&host, rule)))
    }

    /// Whether a DNS result is authorized by this scope. A listed hostname
    /// authorizes its *public* DNS routes, subject to explicit CIDR/IP
    /// exclusions; a non-public answer (loopback, private, link-local /
    /// cloud metadata, CGNAT, ...) for a public hostname is refused unless
    /// the operator explicitly scoped that address/range or a local/lab
    /// name (`localhost`, `*.local`, ...). This is the DNS-rebinding /
    /// metadata-SSRF gate, applied by the pinned resolver and the browser
    /// egress proxy at connect time, so the validated address is the one
    /// connected to (no re-resolution TOCTOU on direct egress; with an
    /// operator-configured proxy the proxy resolves, which is why the
    /// proxy is trusted-operator configuration, not target input).
    /// A CIDR can also authorize a destination reached by hostname; only
    /// matching addresses are returned to the HTTP connector.
    #[must_use]
    pub fn allows_resolved_ip(&self, hostname: &str, address: IpAddr) -> bool {
        let hostname_owned = Self::canonical_rule(hostname)
            .unwrap_or_else(|| hostname.trim_end_matches('.').to_ascii_lowercase());
        let hostname = hostname_owned.as_str();
        let address = address.to_canonical();
        if self
            .exclude
            .iter()
            .any(|rule| Self::host_rule_matches(hostname, rule))
            || self
                .exclude
                .iter()
                .any(|rule| Self::host_matches(&address.to_string(), rule))
        {
            return false;
        }
        let hostname_rules: Vec<&String> = self
            .include
            .iter()
            .filter(|rule| Self::host_rule_matches(hostname, rule))
            .collect();
        let address_included = self
            .include
            .iter()
            .any(|rule| Self::host_matches(&address.to_string(), rule));
        if address_included {
            return true;
        }
        if hostname_rules.is_empty() {
            return false;
        }
        // The hostname alone does not authorize non-public addresses: an
        // explicit local/lab name or an explicit address rule (above) must.
        !Self::is_non_public(address)
            || hostname_rules
                .iter()
                .any(|rule| Self::rule_is_explicitly_local(rule))
            || hostname.parse::<IpAddr>().is_ok()
    }

    /// Browser interception can validate URL hosts, but it cannot apply a
    /// CIDR-only rule to a hostname before Chromium performs DNS resolution.
    /// (The scoped egress proxy still validates the resolved address.)
    #[must_use]
    pub fn allows_browser_url(&self, url: &str) -> bool {
        let Some(parsed) = Self::canonical_url(url) else {
            return false;
        };
        let Some(host) = Self::canonical_host(&parsed) else {
            return false;
        };
        if host.parse::<IpAddr>().is_ok() {
            return self.allows(url);
        }
        self.allows_host_without_resolution(&host) && !self.has_address_exclude()
    }

    /// Classify an endpoint URL as internal (in-scope) or external.
    ///
    /// Relative URLs (no scheme/authority) are same-origin by definition and
    /// are always [`EndpointScope::Internal`]; absolute and
    /// protocol-relative URLs are internal iff the scope allows them.
    /// Anything absolute-looking that does not canonicalize is external
    /// (fail-closed), never internal by accident.
    #[must_use]
    pub fn classify(&self, url: &str) -> EndpointScope {
        // WHATWG URL parsing removes ASCII tab/newline anywhere and
        // strips leading C0 controls/spaces before looking for a scheme.
        let cleaned: String = url
            .chars()
            .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
            .collect();
        let trimmed = cleaned.trim_start_matches(|c: char| c <= ' ');
        // Protocol-relative references inherit the page scheme; WHATWG
        // treats all four slash/backslash pairs as an authority marker
        // for special schemes. Judge the authority under https.
        let bytes = trimmed.as_bytes();
        if bytes.len() >= 2 && matches!(bytes[0], b'/' | b'\\') && matches!(bytes[1], b'/' | b'\\')
        {
            let candidate = format!("https://{}", &trimmed[2..]);
            return if self.allows(&candidate) {
                EndpointScope::Internal
            } else {
                EndpointScope::External
            };
        }
        // Any scheme (`https:`, `javascript:`, `data:`, ...) is absolute;
        // only HTTP(S)/WS(S) in scope can be internal. A colon after a
        // path/query/fragment delimiter is part of a relative reference.
        let mut chars = trimmed.char_indices();
        let has_scheme = match chars.next() {
            Some((_, first)) if first.is_ascii_alphabetic() => {
                let mut scheme = false;
                for (_, c) in chars {
                    if c == ':' {
                        scheme = true;
                        break;
                    }
                    if !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
                        break;
                    }
                }
                scheme
            }
            _ => false,
        };
        if !has_scheme {
            return EndpointScope::Internal;
        }
        if self.allows(trimmed) {
            EndpointScope::Internal
        } else {
            EndpointScope::External
        }
    }
}
