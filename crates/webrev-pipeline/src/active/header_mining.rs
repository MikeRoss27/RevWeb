//! Opt-in differential header mining (wordlist tranche 1): the
//! header-specific candidate rules and probe. Sequencing, budgets
//! and coverage live in the shared engine ([`super::mining`]).

use super::mining::{
    build_candidates, run_mining, Candidate, CandidateRules, MiningInput, MiningPlan, MiningProbe,
    CANARY,
};
use super::transport::{ProbeClient, ProbeResponse};
use crate::wordlists;
use std::collections::BTreeSet;
use webrev_core::{Finding, SessionId};

/// Standard or dangerous names never mined: hop-by-hop and framing
/// headers would corrupt the request, credential headers are the
/// auth lane's business, and negotiation/conditional headers change
/// responses legitimately (pure differential noise).
fn never_mine(name: &str) -> bool {
    let lower_owned = name.to_ascii_lowercase();
    let lower = lower_owned.as_str();
    matches!(
        lower,
        "host"
            | "content-length"
            | "content-type"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "te"
            | "trailer"
            | "upgrade"
            | "cookie"
            | "authorization"
            | "proxy-authorization"
            | "proxy-connection"
            | "accept"
            | "accept-charset"
            | "accept-encoding"
            | "accept-language"
            | "user-agent"
            | "referer"
            | "origin"
            | "range"
            | "if-match"
            | "if-none-match"
            | "if-modified-since"
            | "if-unmodified-since"
            | "if-range"
            | "cache-control"
            | "pragma"
            | "expect"
            | "dnt"
            | "date"
            | "from"
            | "via"
            | "warning"
            | "max-forwards"
    ) || lower.starts_with("sec-")
        || lower.starts_with("proxy-")
        || credential_like(lower)
}

/// Credential-shaped names are never mined with a fake credential:
/// repeated bogus auth material trips lockouts, WAF bans and audit
/// pollution. The maison identity names below are the explicit
/// exception — testing whether the target trusts them is the point
/// of the check, and their canary is an identifier, not a secret.
fn credential_like(lower: &str) -> bool {
    const MAISON_ALLOW: &[&str] = &[
        "x-internal-token",
        "x-service-token",
        "x-debug-token",
        "x-internal-api-key",
    ];
    if MAISON_ALLOW.contains(&lower) {
        return false;
    }
    [
        "cookie",
        "auth",
        "token",
        "password",
        "passwd",
        "secret",
        "session",
        "api-key",
        "apikey",
        "csrf",
        "credential",
        "bearer",
        "private-key",
    ]
    .iter()
    .any(|motif| lower.contains(motif))
}

/// Benign value per family: debug switches expect a boolean, IP
/// headers expect an IP, host overrides a canary host that cannot
/// resolve to a real third party, method overrides stay `GET`.
fn canary_value(name: &str, family: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower == "forwarded" {
        "for=127.0.0.1"
    } else if lower.contains("proto") || lower.contains("scheme") || lower.contains("ssl") {
        "https"
    } else if lower.contains("port") {
        "443"
    } else if (family == "debug" || lower.contains("debug")) && !lower.contains("mode") {
        "1"
    } else if lower.ends_with("-for") || lower.ends_with("-ip") || lower == "x-real-ip" {
        "127.0.0.1"
    } else if lower.contains("host") {
        "revweb-canary.invalid"
    } else if lower.contains("method") {
        "GET"
    } else if lower.contains("url") || lower.contains("uri") || lower.contains("path") {
        "/revweb-canary-7f3a9c"
    } else {
        CANARY
    }
}

struct HeaderProbe<'a> {
    client: &'a ProbeClient<'a>,
    url: &'a str,
}

impl MiningProbe for HeaderProbe<'_> {
    const CHECK: &'static str = "header_mining";
    const LABEL: &'static str = "header mining";
    const DISCLAIMER: &'static str = "Differential signal only: the target reacts to this header, \
         which is not by itself proof of identity trust, debug exposure \
         or cache poisoning. Confirm manually before reporting.";

    async fn baseline(&self) -> Option<ProbeResponse> {
        // Baseline and candidates all carry Cache-Control: no-cache
        // so a shared cache is asked not to store mining responses.
        self.client
            .get_with_header(self.url, true, "Cache-Control", "no-cache", Self::CHECK)
            .await
    }

    async fn control(&self) -> Option<(ProbeResponse, &'static str)> {
        const CONTROL: &str = "X-Revweb-Control-7f3a9c";
        self.client
            .get_with_header(self.url, true, CONTROL, CANARY, Self::CHECK)
            .await
            .map(|response| (response, CONTROL))
    }

    async fn candidate(&self, candidate: &Candidate) -> Option<ProbeResponse> {
        let value = canary_value(&candidate.name, &candidate.family);
        self.client
            .get_with_header(self.url, true, &candidate.name, value, Self::CHECK)
            .await
    }
}

/// Mine one origin URL for trusted header names.
pub(super) async fn check_header_mining(
    client: &ProbeClient<'_>,
    plan: &MiningPlan<'_>,
    input: &MiningInput,
    auth_names: &BTreeSet<String>,
    session: SessionId,
) -> Vec<Finding> {
    let rules = CandidateRules {
        core: wordlists::headers(),
        is_token: wordlists::is_header_token,
        never_mine,
        dedup_key: |name| name.to_ascii_lowercase(),
        excluded: auth_names.clone(),
    };
    let (candidates, truncated) = build_candidates(input, plan.origin, &rules, plan.cap);
    let probe = HeaderProbe {
        client,
        url: plan.url,
    };
    run_mining(client, plan, &probe, candidates, truncated, session).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidates(input: &MiningInput, auth: &BTreeSet<String>, cap: usize) -> Vec<Candidate> {
        let rules = CandidateRules {
            core: wordlists::headers(),
            is_token: wordlists::is_header_token,
            never_mine,
            dedup_key: |name| name.to_ascii_lowercase(),
            excluded: auth.clone(),
        };
        build_candidates(input, "https://app.test", &rules, cap).0
    }

    #[test]
    fn candidates_static_first_then_user_then_core() {
        let input = MiningInput {
            static_names: vec![(None, "X-Custom-Trust".into()), (None, "Host".into())],
            user_names: vec!["X-User-List".into(), "x-custom-trust".into()],
        };
        let candidates = candidates(&input, &BTreeSet::new(), 10);
        assert_eq!(candidates[0].name, "X-Custom-Trust");
        assert_eq!(candidates[0].provenance, "static-extraction");
        assert_eq!(candidates[1].name, "X-User-List");
        assert_eq!(candidates[2].name, "X-Internal-User-Id");
        assert!(candidates.iter().all(|c| c.name != "Host"));
    }

    #[test]
    fn auth_names_are_never_mined() {
        let auth: BTreeSet<String> = ["x-internal-user-id".into()].into();
        let candidates = candidates(&MiningInput::default(), &auth, 5);
        assert!(candidates.iter().all(|c| c.name != "X-Internal-User-Id"));
    }

    #[test]
    fn credential_shaped_names_are_never_mined() {
        for name in [
            "access-token",
            "cookie2",
            "http-cookie",
            "password",
            "php-auth-pw",
            "set-cookie",
            "x-api-key",
            "x-auth-token",
            "x-csrf-token",
            "x-session-id",
        ] {
            assert!(never_mine(name), "{name}");
        }
        // Maison identity exceptions stay minable.
        for name in ["x-internal-token", "x-service-token", "x-internal-user-id"] {
            assert!(!never_mine(name), "{name}");
        }
    }

    #[test]
    fn canary_values_are_benign_per_family() {
        assert_eq!(canary_value("X-Debug", "debug"), "1");
        assert_eq!(canary_value("X-Forwarded-For", "override"), "127.0.0.1");
        assert_eq!(
            canary_value("X-Forwarded-Host", "override"),
            "revweb-canary.invalid"
        );
        assert_eq!(canary_value("X-HTTP-Method-Override", "override"), "GET");
        assert_eq!(canary_value("X-Internal-User-Id", "identity"), CANARY);
    }
}
