// crates/webrev-core/src/security/auth.rs
//! Authentication material for reaching areas behind a login.
//!
//! Carries custom headers, cookies, and an optional bearer token; both the HTTP
//! fetch client and the headless browser apply [`AuthConfig::effective_headers`]
//! so static and dynamic analysis see the same authenticated context.

use crate::error::WebrevError;
use crate::model::session::Scope;
use serde::{Deserialize, Serialize};

/// Credentials/headers to attach to requests to the seed origins only
/// (see [`auth_origin_allows`]); never to every in-scope host.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthConfig {
    /// Arbitrary `(name, value)` headers.
    pub headers: Vec<(String, String)>,
    /// Cookies, collapsed into a single `Cookie` header.
    pub cookies: Vec<(String, String)>,
    /// Optional bearer token, sent as `Authorization: Bearer <token>`.
    pub bearer: Option<String>,
}

/// `Debug` shows names only: values (tokens, cookies, header values) must not
/// reach logs or panic messages through `{:?}`. Serialization is unchanged.
impl std::fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthConfig")
            .field(
                "headers",
                &self.headers.iter().map(|(k, _)| k).collect::<Vec<_>>(),
            )
            .field(
                "cookies",
                &self.cookies.iter().map(|(k, _)| k).collect::<Vec<_>>(),
            )
            .field("bearer", &self.bearer.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl AuthConfig {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.headers.is_empty() && self.cookies.is_empty() && self.bearer.is_none()
    }

    /// The full set of headers to send, with `Cookie` and `Authorization`
    /// synthesized from the structured fields.
    #[must_use]
    pub fn effective_headers(&self) -> Vec<(String, String)> {
        let mut out = self.headers.clone();
        if !self.cookies.is_empty() {
            let cookie = self
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            out.push(("Cookie".to_owned(), cookie));
        }
        if let Some(bearer) = &self.bearer {
            out.push(("Authorization".to_owned(), format!("Bearer {bearer}")));
        }
        out
    }

    /// Fail-closed validation of every header/cookie/bearer this config
    /// would send. A malformed entry is an explicit error before any scan,
    /// never silently dropped (which would run the scan unauthenticated
    /// while the operator believes otherwise) and never echoed back (the
    /// value may be a credential).
    pub fn validate(&self) -> crate::Result<()> {
        fn header_name_ok(name: &str) -> bool {
            !name.is_empty()
                && name.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(
                            b,
                            b'!' | b'#'
                                | b'$'
                                | b'%'
                                | b'&'
                                | b'\''
                                | b'*'
                                | b'+'
                                | b'-'
                                | b'.'
                                | b'^'
                                | b'_'
                                | b'`'
                                | b'|'
                                | b'~'
                        )
                })
        }
        fn header_value_ok(value: &str) -> bool {
            value
                .bytes()
                .all(|b| b == b'\t' || (0x20..0x7f).contains(&b) || b >= 0x80)
        }
        for (name, value) in &self.headers {
            if !header_name_ok(name) {
                return Err(WebrevError::Auth(
                    "invalid authentication header name".into(),
                ));
            }
            if !header_value_ok(value) {
                return Err(WebrevError::Auth(format!(
                    "invalid value for authentication header {name}"
                )));
            }
        }
        for (name, value) in &self.cookies {
            // A `;` or control character would smuggle extra cookies/headers.
            if name.is_empty()
                || name
                    .bytes()
                    .any(|b| b <= b' ' || matches!(b, b';' | b'=' | b','))
                || value.bytes().any(|b| b < b' ' || b == 0x7f || b == b';')
            {
                return Err(WebrevError::Auth(
                    "invalid authentication cookie (name=value, no ';' or control characters)"
                        .into(),
                ));
            }
        }
        if let Some(bearer) = &self.bearer {
            if bearer.is_empty() || bearer.bytes().any(|b| b <= b' ' || b == 0x7f) {
                return Err(WebrevError::Auth(
                    "invalid bearer token (empty or contains whitespace/control characters)".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Canonical origin (`scheme://host:port`, explicit port, WHATWG host) of a
/// seed URL, or `None` when the URL is not an unambiguous HTTP(S)/WS(S)
/// target. WS(S) is folded onto HTTP(S): a `wss://` socket on the seed host
/// is the same origin as the `https://` seed.
#[must_use]
pub fn canonical_origin(url: &str) -> Option<String> {
    let parsed = Scope::canonical_url(url)?;
    let scheme = match parsed.scheme() {
        "http" | "ws" => "http",
        "https" | "wss" => "https",
        _ => return None,
    };
    let host = Scope::canonical_host(&parsed)?;
    let port = parsed.port_or_known_default()?;
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    Some(format!("{scheme}://{host}:{port}"))
}

/// Whether operator credentials may be sent to `url`: only when its exact
/// origin (scheme + host + port) is one of the explicitly seeded origins.
/// A sibling subdomain, another port, or an `https`→`http` downgrade of the
/// same host receives no auth, even inside scope; seeding that origin
/// explicitly is how the operator authorizes it.
#[must_use]
pub fn auth_origin_allows(auth_origins: &[String], url: &str) -> bool {
    canonical_origin(url).is_some_and(|origin| {
        auth_origins
            .iter()
            .any(|allowed| canonical_origin(allowed).is_some_and(|allowed| allowed == origin))
    })
}

/// The seed origins credentials are bound to, canonicalized and de-duplicated.
#[must_use]
pub fn auth_origins_from_seeds(seeds: &[String]) -> Vec<String> {
    let mut origins: Vec<String> = seeds.iter().filter_map(|s| canonical_origin(s)).collect();
    origins.sort();
    origins.dedup();
    origins
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthesizes_cookie_and_bearer() {
        let auth = AuthConfig {
            headers: vec![("X-Env".into(), "staging".into())],
            cookies: vec![("sid".into(), "abc".into()), ("csrf".into(), "xyz".into())],
            bearer: Some("tok".into()),
        };
        let headers = auth.effective_headers();
        assert!(headers.contains(&("X-Env".to_owned(), "staging".to_owned())));
        assert!(headers.contains(&("Cookie".to_owned(), "sid=abc; csrf=xyz".to_owned())));
        assert!(headers.contains(&("Authorization".to_owned(), "Bearer tok".to_owned())));
    }

    #[test]
    fn debug_never_shows_credential_values() {
        let auth = AuthConfig {
            headers: vec![("X-Api-Key".into(), "hdr-secret-1".into())],
            cookies: vec![("sid".into(), "cookie-secret-2".into())],
            bearer: Some("bearer-secret-3".into()),
        };
        let shown = format!("{auth:?} {auth:#?}");
        for secret in ["hdr-secret-1", "cookie-secret-2", "bearer-secret-3"] {
            assert!(!shown.contains(secret), "{secret} leaked: {shown}");
        }
        assert!(shown.contains("X-Api-Key") && shown.contains("sid"));
    }

    #[test]
    fn empty_by_default() {
        assert!(AuthConfig::default().is_empty());
    }

    #[test]
    fn minimal_account_file_deserializes() {
        let auth: AuthConfig = serde_json::from_str(r#"{"bearer":"test-token"}"#).unwrap();
        assert_eq!(auth.bearer.as_deref(), Some("test-token"));
        assert_eq!(
            auth.headers,
            [] as [(std::string::String, std::string::String); 0]
        );
        assert_eq!(
            auth.cookies,
            [] as [(std::string::String, std::string::String); 0]
        );
    }
    #[test]
    fn validate_rejects_malformed_headers_cookies_and_bearer() {
        let bad_name = AuthConfig {
            headers: vec![("Bad Name".into(), "v".into())],
            ..AuthConfig::default()
        };
        assert!(bad_name.validate().is_err());
        let bad_value = AuthConfig {
            headers: vec![("X-Api-Key".into(), "v\r\nInjected: 1".into())],
            ..AuthConfig::default()
        };
        let err = bad_value.validate().unwrap_err().to_string();
        assert!(err.contains("X-Api-Key"), "{err}");
        assert!(!err.contains("Injected"), "{err}");
        let bad_cookie = AuthConfig {
            cookies: vec![("sid".into(), "a; admin=1".into())],
            ..AuthConfig::default()
        };
        assert!(bad_cookie.validate().is_err());
        let bad_bearer = AuthConfig {
            bearer: Some("two words".into()),
            ..AuthConfig::default()
        };
        assert!(bad_bearer.validate().is_err());
        // Sane material passes.
        let good = AuthConfig {
            headers: vec![("X-Api-Key".into(), "abc123".into())],
            cookies: vec![("sid".into(), "abc".into())],
            bearer: Some("tok".into()),
        };
        assert!(good.validate().is_ok());
        assert!(AuthConfig::default().validate().is_ok());
    }

    #[test]
    fn auth_is_bound_to_the_exact_seed_origin() {
        let origins = auth_origins_from_seeds(&["https://app.example.com/login".into()]);
        assert_eq!(origins, ["https://app.example.com:443"]);
        assert!(auth_origin_allows(&origins, "https://app.example.com/api"));
        assert!(auth_origin_allows(
            &origins,
            "https://app.example.com:443/api"
        ));
        assert!(auth_origin_allows(&origins, "wss://app.example.com/socket"));
        // Sibling subdomain, downgrade, other port, userinfo: no auth.
        assert!(!auth_origin_allows(&origins, "https://api.example.com/api"));
        assert!(!auth_origin_allows(&origins, "http://app.example.com/api"));
        assert!(!auth_origin_allows(
            &origins,
            "https://app.example.com:8443/api"
        ));
        assert!(!auth_origin_allows(
            &origins,
            "https://app.example.com@evil.example/api"
        ));
        assert!(!auth_origin_allows(&[], "https://app.example.com/api"));
        // Explicitly seeding the second origin authorizes it.
        let both = auth_origins_from_seeds(&[
            "https://app.example.com/".into(),
            "https://api.example.com/".into(),
        ]);
        assert!(auth_origin_allows(&both, "https://api.example.com/api"));
    }
}
