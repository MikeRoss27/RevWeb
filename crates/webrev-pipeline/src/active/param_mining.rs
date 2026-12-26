//! Opt-in differential parameter mining (wordlist tranche 2): the
//! parameter-specific candidate rules and probe. Sequencing,
//! budgets and coverage live in the shared engine
//! ([`super::mining`]); placement is the query string of the safest
//! URL per origin, appended to — never overwriting — any parameters
//! already there.
//!
//! Query placement only in this tranche: JSON/form body fields the
//! extractor names are tested as query parameters too (many
//! frameworks merge both), but no body is ever sent by this check.

use super::mining::{
    build_candidates, run_mining, Candidate, CandidateRules, MiningInput, MiningPlan, MiningProbe,
    CANARY,
};
use super::transport::{ProbeClient, ProbeResponse};
use crate::wordlists;
use std::collections::BTreeSet;
use webrev_core::{Finding, SessionId};

/// Name segments (split on non-alphanumerics and camelCase) that
/// make a parameter credential-shaped, destructive, or an action
/// dispatcher. Such names are never mined, from any source —
/// static extraction, operator list or embedded core (the maison
/// core's `token`/`key`/`secret`/`signature` and `SamLists`'
/// `action` are data, not permission). There is deliberately no
/// maison allowlist here, unlike header identity names: a fake
/// credential in a query string lands in logs, history and caches,
/// and a `?delete=…`/`?action=…` GET can mutate state. Segment
/// matching keeps `author` (identity) minable while `auth_token`
/// and `accessToken` are refused.
const NEVER_SEGMENTS: &[&str] = &[
    // Credential-shaped.
    "password",
    "passwd",
    "pwd",
    "token",
    "secret",
    "session",
    "csrf",
    "xsrf",
    "auth",
    "cookie",
    "credential",
    "credentials",
    "bearer",
    "jwt",
    "signature",
    "otp",
    "pin",
    "key",
    // Destructive / state-changing / dispatch.
    "delete",
    "remove",
    "destroy",
    "logout",
    "logoff",
    "signout",
    "unsubscribe",
    "deactivate",
    "terminate",
    "purge",
    "wipe",
    "revoke",
    "checkout",
    "purchase",
    "pay",
    "payment",
    "buy",
    "transfer",
    "withdraw",
    "cancel",
    "reset",
    "erase",
    "drop",
    "action",
    "cmd",
    "command",
    "exec",
    "execute",
    "method",
];

fn segments(lower: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut previous_lower = false;
    for ch in lower.chars() {
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            previous_lower = false;
            continue;
        }
        if ch.is_ascii_uppercase() && previous_lower && !current.is_empty() {
            out.push(std::mem::take(&mut current));
        }
        previous_lower = ch.is_ascii_lowercase();
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

/// Names never mined as parameters. Segmenting runs on the
/// original name so camelCase boundaries survive (`accessToken`,
/// `paymentId`); substring motifs run on the lowercase form for
/// fused spellings (`accesstoken`).
fn never_mine(name: &str) -> bool {
    let lower_owned = name.to_ascii_lowercase();
    let lower = lower_owned.as_str();
    // Tracking parameters: a fake click id pollutes analytics and
    // tells us nothing about hidden behaviour.
    if lower.starts_with("utm_")
        || matches!(
            lower,
            "fbclid" | "gclid" | "dclid" | "msclkid" | "ttclid" | "_ga" | "_gl"
        )
    {
        return true;
    }
    // Prototype-pollution shapes belong to that dedicated check,
    // with its own proof; mining them here would double-send.
    if matches!(
        lower,
        "__proto__" | "constructor" | "prototype" | "__definegetter__" | "__definesetter__"
    ) {
        return true;
    }
    // Substring motifs for fused spellings (`accesstoken`,
    // `csrfmiddlewaretoken`, `userpassword`). `auth` is excluded
    // here so `author` stays minable; it is segment-matched below.
    if [
        "password",
        "passwd",
        "token",
        "secret",
        "session",
        "csrf",
        "xsrf",
        "cookie",
        "credential",
        "bearer",
        "payment",
        "logout",
        "checkout",
        "apikey",
        "saml",
    ]
    .iter()
    .any(|motif| lower.contains(motif))
    {
        return true;
    }
    // Exact credential names whose segment form is too generic to
    // block everywhere (`country_code`, `pass_through` stay
    // minable; bare `code`/`pass` do not).
    if matches!(lower, "code" | "pass") {
        return true;
    }
    segments(name)
        .iter()
        .any(|segment| NEVER_SEGMENTS.contains(&segment.as_str()))
}

/// Benign value per name/family. Boolean switches get `1` (the
/// flag itself is the probe; no credential, no real identifier).
/// Redirect/file/money/identity names get the canary identifier —
/// never a URL, path, amount or another user's id — so a honoured
/// parameter can reflect or react without being aimed anywhere.
/// Pagination gets a small page number so type validation does not
/// drown the differential in 400s.
fn canary_value(name: &str, family: &str) -> &'static str {
    const SWITCHES: &[&str] = &[
        "debug",
        "preview",
        "trace",
        "test",
        "dev",
        "internal",
        "beta",
        "admin",
        "is_admin",
        "isadmin",
        "sudo",
        "superuser",
        "staff",
        "privileged",
        "visible",
        "public",
        "private",
        "shared",
        "published",
        "archived",
        "deleted",
    ];
    let lower = name.to_ascii_lowercase();
    if family == "debug" || SWITCHES.contains(&lower.as_str()) {
        "1"
    } else if matches!(
        lower.as_str(),
        "page" | "per_page" | "perpage" | "limit" | "offset" | "size" | "count"
    ) {
        "2"
    } else {
        CANARY
    }
}

/// Append `name=value` to `url`'s query string, preserving the
/// existing query byte-for-byte (no re-encoding of signed or
/// ordered parameters) and dropping any fragment. `None` when the
/// name is already present — an existing parameter is never
/// overwritten or duplicated; the baseline already carries it, so
/// the candidate is known-present, not untested.
fn candidate_url(url: &str, name: &str, value: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(url).ok()?;
    if parsed.query_pairs().any(|(existing, _)| existing == name) {
        return None;
    }
    let base = url.split('#').next().unwrap_or(url);
    let separator = if base.contains('?') {
        if base.ends_with('?') || base.ends_with('&') {
            ""
        } else {
            "&"
        }
    } else {
        "?"
    };
    Some(format!(
        "{base}{separator}{}={}",
        percent_encode(name),
        percent_encode(value)
    ))
}

fn percent_encode(text: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

struct ParamProbe<'a> {
    client: &'a ProbeClient<'a>,
    url: &'a str,
}

impl ParamProbe<'_> {
    /// Every mining GET carries `Cache-Control: no-cache`, baseline
    /// included, so a shared cache is asked not to store a
    /// canary-reflecting response. Mission auth still rides only to
    /// exact seeded origins, inside `ProbeClient`.
    async fn get(&self, url: &str) -> Option<ProbeResponse> {
        self.client
            .get_with_header(url, true, "Cache-Control", "no-cache", Self::CHECK)
            .await
    }
}

impl MiningProbe for ParamProbe<'_> {
    const CHECK: &'static str = "param_mining";
    const LABEL: &'static str = "param mining";
    const DISCLAIMER: &'static str =
        "Differential signal only: the target reacts to this parameter, \
         which is not by itself proof of a hidden debug, identity or \
         mass-assignment flaw. Confirm manually before reporting.";

    async fn baseline(&self) -> Option<ProbeResponse> {
        self.get(self.url).await
    }

    async fn control(&self) -> Option<(ProbeResponse, &'static str)> {
        const CONTROL: &str = "revweb-control-7f3a9c";
        let url = candidate_url(self.url, CONTROL, CANARY)?;
        self.get(&url).await.map(|response| (response, CONTROL))
    }

    async fn candidate(&self, candidate: &Candidate) -> Option<ProbeResponse> {
        let value = canary_value(&candidate.name, &candidate.family);
        // Already-present name: known-present, skip without a
        // request (see `candidate_url`).
        if reqwest::Url::parse(self.url)
            .is_ok_and(|parsed| parsed.query_pairs().any(|(n, _)| n == candidate.name))
        {
            return None;
        }
        // Any other failure to build the URL is inconclusive,
        // never a silent negative.
        let Some(url) = candidate_url(self.url, &candidate.name, value) else {
            self.client.inconclusive(Self::CHECK);
            return None;
        };
        // Second gate on the resulting URL: the name filter should
        // have caught every destructive shape, so a hit here means
        // the filter and the guard disagree — record inconclusive
        // and send nothing.
        if super::destructive::destructive_keyword(&url).is_some() {
            self.client.inconclusive(Self::CHECK);
            return None;
        }
        self.get(&url).await
    }
}

/// Mine one origin URL for honoured parameter names.
pub(super) async fn check_param_mining(
    client: &ProbeClient<'_>,
    plan: &MiningPlan<'_>,
    input: &MiningInput,
    session: SessionId,
) -> Vec<Finding> {
    let rules = CandidateRules {
        core: wordlists::params(),
        is_token: wordlists::is_param_token,
        never_mine,
        // Parameter names are case-sensitive: `isAdmin` and
        // `isadmin` are distinct candidates.
        dedup_key: |name| name.to_owned(),
        excluded: BTreeSet::new(),
    };
    let (candidates, truncated) = build_candidates(input, plan.origin, &rules, plan.cap);
    let probe = ParamProbe {
        client,
        url: plan.url,
    };
    run_mining(client, plan, &probe, candidates, truncated, session).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidates(input: &MiningInput, cap: usize) -> (Vec<Candidate>, bool) {
        let rules = CandidateRules {
            core: wordlists::params(),
            is_token: wordlists::is_param_token,
            never_mine,
            dedup_key: |name| name.to_owned(),
            excluded: BTreeSet::new(),
        };
        build_candidates(input, "https://app.test", &rules, cap)
    }

    #[test]
    fn candidates_static_first_then_user_then_core_case_sensitive() {
        let input = MiningInput {
            static_names: vec![
                (None, "internal_preview".into()),
                (Some("https://other.test".into()), "foreign_only".into()),
            ],
            user_names: vec!["isAdmin".into(), "isadmin".into()],
        };
        let (candidates, _) = candidates(&input, 10);
        assert_eq!(candidates[0].name, "internal_preview");
        assert_eq!(candidates[0].provenance, "static-extraction");
        assert_eq!(candidates[1].name, "isAdmin");
        assert_eq!(candidates[2].name, "isadmin");
        assert_eq!(candidates[3].name, "debug");
        assert!(candidates.iter().all(|c| c.name != "foreign_only"));
    }

    #[test]
    fn credential_and_destructive_names_are_never_mined() {
        for name in [
            "password",
            "user_password",
            "access_token",
            "accesstoken",
            "csrf_token",
            "csrfmiddlewaretoken",
            "session_id",
            "auth",
            "auth_token",
            "api_key",
            "key",
            "secret",
            "signature",
            "token",
            "delete",
            "action",
            "logout",
            "pay",
            "payment_id",
            "_method",
            "cmd",
            "__proto__",
            "constructor",
            "utm_source",
            "fbclid",
            "accessToken",
            "paymentId",
            "userPassword",
            "apiKey",
            "apikey",
            "code",
            "pass",
            "SAMLResponse",
        ] {
            assert!(never_mine(name), "{name}");
        }
        // Segment matching: identity names containing a motif as a
        // substring of a longer word stay minable.
        for name in [
            "author",
            "debug",
            "role",
            "tenant_id",
            "redirect_uri",
            "monkey",
        ] {
            assert!(!never_mine(name), "{name}");
        }
        // The embedded core's own dangerous head entries are
        // filtered by the same rule, not by data curation.
        let (candidates, _) = candidates(&MiningInput::default(), 3000);
        for banned in ["token", "key", "secret", "signature", "action"] {
            assert!(candidates.iter().all(|c| c.name != banned), "{banned}");
        }
    }

    #[test]
    fn canary_values_are_benign_per_family() {
        assert_eq!(canary_value("debug", "debug"), "1");
        assert_eq!(canary_value("is_admin", "identity"), "1");
        assert_eq!(canary_value("role", "identity"), CANARY);
        assert_eq!(canary_value("user_id", "identity"), CANARY);
        assert_eq!(canary_value("redirect_uri", "redirect"), CANARY);
        assert_eq!(canary_value("file", "file"), CANARY);
        assert_eq!(canary_value("discount", "money"), CANARY);
        assert_eq!(canary_value("page", "generic"), "2");
    }

    #[test]
    fn candidate_url_appends_without_overwriting() {
        assert_eq!(
            candidate_url("https://app.test/", "debug", "1").as_deref(),
            Some("https://app.test/?debug=1")
        );
        // Existing query preserved byte-for-byte, fragment dropped.
        assert_eq!(
            candidate_url("https://app.test/x?a=%2Fb&page=1#frag", "debug", "1").as_deref(),
            Some("https://app.test/x?a=%2Fb&page=1&debug=1")
        );
        // Already present: never duplicated or overwritten.
        assert_eq!(
            candidate_url("https://app.test/?debug=0", "debug", "1"),
            None
        );
        // Array-style names are percent-encoded on the wire.
        assert_eq!(
            candidate_url("https://app.test/", "filter[name]", CANARY).as_deref(),
            Some("https://app.test/?filter%5Bname%5D=revweb-canary-7f3a9c")
        );
    }
}
