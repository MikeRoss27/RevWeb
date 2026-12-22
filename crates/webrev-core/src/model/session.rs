// crates/webrev-core/src/model/session.rs
//! Mission / session identity and scoping rules.

mod scope;

pub use scope::Scope;

use crate::error::WebrevError;
#[cfg(test)]
use crate::model::endpoint::EndpointScope;
use serde::{Deserialize, Serialize};
use std::fmt;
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

    /// F6 regression: `classify` judged against a CIDR scope (the
    /// combination the separate classify/CIDR tests never pinned):
    /// literal IPs inside the range are internal, outside or inside an
    /// excluded sub-range are external, protocol-relative and numeric
    /// spellings are judged as the address they name.
    #[test]
    fn classify_against_cidr_scope_and_excluded_subrange() {
        let scope = Scope::new(vec!["192.0.2.0/24".into()], vec!["192.0.2.128/25".into()]);
        assert_eq!(
            scope.classify("https://192.0.2.127/x"),
            EndpointScope::Internal
        );
        assert_eq!(
            scope.classify("https://192.0.2.128/x"),
            EndpointScope::External,
            "excluded sub-range wins inside classify too"
        );
        assert_eq!(
            scope.classify("https://192.0.3.9/x"),
            EndpointScope::External
        );
        assert_eq!(scope.classify("//192.0.2.9/x"), EndpointScope::Internal);
        assert_eq!(scope.classify("//192.0.3.9/x"), EndpointScope::External);
        // 3221225993 == 192.0.2.9 in WHATWG numeric spelling.
        assert_eq!(
            scope.classify("http://3221225993/x"),
            EndpointScope::Internal
        );
        // A hostname under a CIDR-only scope classifies internal (the
        // name alone cannot be judged); the resolved address is what
        // the CIDR actually gates, via allows_resolved_ip at connect
        // time. Pinned so the two layers cannot drift apart silently.
        assert_eq!(
            scope.classify("https://api.outside.test/x"),
            EndpointScope::Internal
        );
        assert!(!scope.allows_resolved_ip("api.outside.test", "198.51.100.8".parse().unwrap()));
    }
}
