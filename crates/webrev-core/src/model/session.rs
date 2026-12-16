// crates/webrev-core/src/model/session.rs
//! Mission / session identity and scoping rules.

use crate::error::WebrevError;
use crate::model::endpoint::EndpointScope;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;
use url::Url;
use uuid::Uuid;

/// Opaque identifier for one analysis run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SessionId(Uuid);

impl SessionId {
    /// Generate a fresh random session id.
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    /// Access the underlying UUID (used by the storage layer as a primary key).
    #[must_use]
    pub fn as_uuid(&self) -> Uuid {
        self.0
    }

    /// Reconstruct a session id from its textual UUID form.
    pub fn parse(s: &str) -> Result<Self, WebrevError> {
        Uuid::parse_str(s)
            .map(Self)
            .map_err(|e| WebrevError::Config(format!("invalid session id {s:?}: {e}")))
    }
}

impl Default for SessionId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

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

/// A full analysis mission: identity, human name, scope, and seed URLs.
/// `Debug` redacts seed URLs (RUST-8): a seed can carry a token.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mission {
    pub id: SessionId,
    pub name: String,
    pub scope: Scope,
    pub seeds: Vec<String>,
}

impl fmt::Debug for Mission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mission")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("scope", &self.scope)
            .field(
                "seeds",
                &self
                    .seeds
                    .iter()
                    .map(|seed| crate::security::sanitize::redact_url(seed))
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl Mission {
    #[must_use]
    pub fn new(name: impl Into<String>, scope: Scope, seeds: Vec<String>) -> Self {
        Self {
            id: SessionId::new(),
            name: name.into(),
            scope,
            seeds,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_fail_closed_by_default() {
        let scope = Scope::default();
        assert!(!scope.allows("https://example.com/"));
    }

    #[test]
    fn scope_matches_subdomains_and_excludes() {
        let scope = Scope::new(vec!["example.com".into()], vec!["admin.example.com".into()]);
        assert!(scope.allows("https://example.com/path"));
        assert!(scope.allows("https://api.example.com/v1?x=1"));
        assert!(!scope.allows("https://admin.example.com/"));
        assert!(!scope.allows("https://evil.test/"));
    }

    #[test]
    fn host_parsing_strips_userinfo_and_port() {
        assert_eq!(
            Scope::host_of("https://user:pass@api.example.com:8443/x").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(Scope::host_of("not a url"), None);
        // WHATWG collapses the empty authority: the host really is `nohost`,
        // which is what reqwest would connect to, so scope judges that.
        assert_eq!(Scope::host_of("https:///nohost").as_deref(), Some("nohost"));
        assert_eq!(Scope::host_of("/relative/path"), None);
    }

    #[test]
    fn ipv6_scope_keeps_the_full_address_and_dns_matching_ignores_case() {
        assert_eq!(
            Scope::host_of("http://[::1]:8080/api").as_deref(),
            Some("::1")
        );
        let scope = Scope::new(vec!["::1".into()], vec![]);
        assert!(scope.allows("http://[::1]:8080/"));
        assert!(!scope.allows("http://[2001:db8::1]:8080/"));
        let scope = Scope::new(vec!["EXAMPLE.COM".into()], vec!["Admin.Example.com".into()]);
        assert!(scope.allows("https://Api.example.com/"));
        assert!(!scope.allows("https://admin.example.com/"));
        assert!(!scope.allows("https://evilexample.com/"));
    }

    #[test]
    fn cidr_scope_matches_literal_ipv4_and_ipv6_boundaries() {
        let scope = Scope::new(
            vec!["192.0.2.0/24".into(), "2001:db8:abcd::/48".into()],
            vec![],
        );
        assert!(scope.allows("https://192.0.2.0/"));
        assert!(scope.allows("https://192.0.2.255/"));
        assert!(!scope.allows("https://192.0.3.0/"));
        assert!(scope.allows("http://[2001:db8:abcd::1]/"));
        assert!(!scope.allows("http://[2001:db8:abce::1]/"));
    }

    #[test]
    fn cidr_scope_gates_resolved_hosts_and_exclusions_win() {
        let cidr_scope = Scope::new(vec!["192.0.2.0/24".into()], vec![]);
        assert!(cidr_scope.allows("https://api.outside.test/"));
        assert!(!cidr_scope.allows_browser_url("https://api.outside.test/"));
        assert!(cidr_scope.allows_resolved_ip("api.outside.test", "192.0.2.8".parse().unwrap()));
        assert!(!cidr_scope.allows_resolved_ip("api.outside.test", "198.51.100.8".parse().unwrap()));

        let excluded = Scope::new(vec!["example.test".into()], vec!["192.0.2.128/25".into()]);
        assert!(excluded.allows("https://api.example.test/"));
        assert!(excluded.allows_resolved_ip("api.example.test", "192.0.2.127".parse().unwrap()));
        assert!(!excluded.allows_resolved_ip("api.example.test", "192.0.2.128".parse().unwrap()));
        assert!(!excluded.allows("https://192.0.2.128/"));
    }

    #[test]
    fn domain_scope_does_not_authorize_literal_ip_targets() {
        let scope = Scope::new(vec!["example.test".into()], vec![]);
        assert!(scope.allows("https://api.example.test/"));
        assert!(!scope.allows("http://192.0.2.3/"));
        assert!(!scope.allows_browser_url("http://192.0.2.3/"));
    }

    #[test]
    fn classify_internal_vs_external() {
        let scope = Scope::new(vec!["example.com".into()], vec![]);
        // Relative URLs are same-origin => internal.
        assert_eq!(scope.classify("/api/users"), EndpointScope::Internal);
        // In-scope absolute host => internal.
        assert_eq!(
            scope.classify("https://api.example.com/v1"),
            EndpointScope::Internal
        );
        // Out-of-scope absolute host => external.
        assert_eq!(
            scope.classify("https://cdn.jsdelivr.net/x.js"),
            EndpointScope::External
        );
    }
    #[test]
    fn whatwg_spellings_cannot_smuggle_an_out_of_scope_host() {
        let scope = Scope::new(vec!["cible.example".into()], vec![]);
        // Backslash: WHATWG reads evil.example as host, the rest as path.
        assert!(!scope.allows(r"https://evil.example\@cible.example/"));
        assert_eq!(
            Scope::host_of(r"https://evil.example\@cible.example/").as_deref(),
            Some("evil.example")
        );
        // Userinfo confusion, single or multiple `@`: refused outright.
        assert!(!scope.allows("https://cible.example@evil.example/"));
        assert!(!scope.allows("https://a@b@cible.example/"));
        assert!(!scope.allows("https://user:pass@cible.example/"));
        // Non-HTTP schemes and garbage never pass.
        assert!(!scope.allows("ftp://cible.example/"));
        assert!(!scope.allows("cible.example"));
        assert!(!scope.allows("https://cible.example.evil.example/"));
        // Sane in-scope spellings still pass: subdomain, trailing dot, case,
        // explicit port, percent-encoded host.
        assert!(scope.allows("https://api.cible.example/v1"));
        assert!(scope.allows("https://API.CIBLE.EXAMPLE./v1"));
        assert!(scope.allows("https://cible.example:8443/v1"));
        assert!(scope.allows("https://%63ible.example/v1"));
    }

    #[test]
    fn numeric_ip_spellings_are_judged_as_the_ip_they_name() {
        let cidr = Scope::new(vec!["127.0.0.0/8".into()], vec![]);
        for spelling in [
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0177.0.0.1/",
            "http://127.1/",
            "http://[::ffff:127.0.0.1]/",
        ] {
            assert!(cidr.allows(spelling), "{spelling}");
            assert_eq!(Scope::host_of(spelling).as_deref(), Some("127.0.0.1"));
        }
        // A hostname scope does not authorize the loopback those spellings name.
        let named = Scope::new(vec!["example.com".into()], vec![]);
        assert!(!named.allows("http://2130706433/"));
        assert!(!named.allows("http://0x7f000001/"));
        // And a CIDR scope does not authorize a different numeric host.
        assert!(!cidr.allows("http://134744072/")); // 8.8.8.8
    }

    #[test]
    fn public_hostname_never_authorizes_non_public_dns_answers() {
        let scope = Scope::new(vec!["example.com".into()], vec![]);
        for blocked in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.5",
            "192.168.1.5",
            "169.254.169.254",
            "100.100.100.200",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(
                !scope.allows_resolved_ip("api.example.com", blocked.parse().unwrap()),
                "{blocked}"
            );
        }
        // Public answers for the in-scope name still pass.
        assert!(scope.allows_resolved_ip("api.example.com", "93.184.216.34".parse().unwrap()));
        assert!(scope.allows_resolved_ip(
            "api.example.com",
            "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()
        ));
        // Out-of-scope names get nothing, public or not.
        assert!(!scope.allows_resolved_ip("evil.example", "93.184.216.34".parse().unwrap()));
    }

    #[test]
    fn explicit_local_scope_still_authorizes_local_answers() {
        // Seed/scope is explicitly loopback: lab usage keeps working.
        let loopback = Scope::new(vec!["127.0.0.1".into()], vec![]);
        assert!(loopback.allows_resolved_ip("localhost", "127.0.0.1".parse().unwrap()));
        assert!(loopback.allows("http://127.0.0.1:8080/"));
        let named = Scope::new(vec!["localhost".into()], vec![]);
        assert!(named.allows_resolved_ip("localhost", "127.0.0.1".parse().unwrap()));
        assert!(named.allows_resolved_ip("localhost", "::1".parse().unwrap()));
        let lab = Scope::new(vec!["app.lan".into()], vec![]);
        assert!(lab.allows_resolved_ip("app.lan", "192.168.1.20".parse().unwrap()));
        // Explicit private CIDR authorizes a public name resolving into it
        // (split-horizon), and only into it.
        let split = Scope::new(vec!["example.com".into(), "10.0.0.0/8".into()], vec![]);
        assert!(split.allows_resolved_ip("api.example.com", "10.1.2.3".parse().unwrap()));
        assert!(!split.allows_resolved_ip("api.example.com", "192.168.1.1".parse().unwrap()));
        // Exclusions still win over the local pass.
        let excluded = Scope::new(vec!["localhost".into()], vec!["127.0.0.1".into()]);
        assert!(!excluded.allows_resolved_ip("localhost", "127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn classify_protocol_relative_and_userinfo_as_external() {
        let scope = Scope::new(vec!["example.com".into()], vec![]);
        assert_eq!(scope.classify("//evil.test/x"), EndpointScope::External);
        assert_eq!(
            scope.classify("//api.example.com/x"),
            EndpointScope::Internal
        );
        assert_eq!(
            scope.classify("https://example.com@evil.test/x"),
            EndpointScope::External
        );
    }

    #[test]
    fn scope_rules_are_canonicalized_like_target_hosts() {
        // Exclusions written in another WHATWG spelling of the same host
        // must still exclude it (reports/library callers do not pass
        // through the CLI's stricter scope spelling validation).
        let idna = Scope::new(
            vec!["example.com".into()],
            vec!["münchen.example.com".into()],
        );
        assert!(!idna.allows("https://xn--mnchen-3ya.example.com/"));
        let percent = Scope::new(
            vec!["example.com".into()],
            vec!["%63ible.example.com".into()],
        );
        assert!(!percent.allows("https://cible.example.com/"));
        let numeric = Scope::new(vec!["127.0.0.0/8".into()], vec!["0x7f.1".into()]);
        assert!(!numeric.allows("http://127.0.0.1/"));
        assert!(!numeric.allows_resolved_ip("localhost", "127.0.0.1".parse().unwrap()));
        let bracket = Scope::new(vec!["::1".into()], vec!["[::1]".into()]);
        assert!(!bracket.allows("http://[::1]/"));
        assert!(!bracket.allows_resolved_ip("[::1]", "::1".parse().unwrap()));
        // A rule carrying a port is not silently widened to the host.
        let ported = Scope::new(vec!["example.com:8443".into()], vec![]);
        assert!(!ported.allows("https://example.com/"));
    }

    #[test]
    fn classify_uses_whatwg_absolute_reference_spellings() {
        let scope = Scope::new(vec!["example.com".into()], vec![]);
        for external in [
            r"/\evil.test/x",
            r"\/evil.test/x",
            "javascript:alert(1)",
            "data:text/html,hi",
            "https:\n//evil.test/x",
            "\u{1}https://evil.test/x",
        ] {
            assert_eq!(
                scope.classify(external),
                EndpointScope::External,
                "{external:?}"
            );
        }
        assert_eq!(
            scope.classify("/api?next=https://evil.test"),
            EndpointScope::Internal
        );
    }
}
