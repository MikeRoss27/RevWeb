//! Opt-in differential header mining (wordlist tranche 1).
//!
//! Candidates, in order: header names extracted statically from the
//! target's own code, operator-supplied local wordlist names, then
//! the embedded curated core. Each candidate is sent once with a
//! benign canary value against a repeated baseline; a difference is
//! only a finding after a unit confirmation repeat. The shared
//! active request budget, scope gate, auth-origin rule and pacing
//! all come from [`ProbeClient`]; a 429 stops the check outright.
//!
//! A changed response is a signal, not proof of exploitability:
//! findings carry `Signal` evidence and say so.

use super::client::vuln_finding;
use super::evidence::attach;
use super::transport::{ProbeClient, ProbeResponse};
use crate::wordlists;
use std::collections::BTreeSet;
use webrev_core::{Confidence, EvidenceVerdict, Finding, SessionId, Severity};

/// Benign canary value. Unique enough to spot reflection, shaped
/// like an ordinary identifier so identity-shaped headers accept it.
pub(super) const CANARY: &str = "revweb-canary-7f3a9c";

/// Origins mined per scan. Mining is the most request-hungry check;
/// the candidate cap and shared budget bound it further.
const MAX_MINING_ORIGINS: usize = 5;

/// Operator/target-derived candidate names for one scan.
#[derive(Debug, Default, Clone)]
pub struct HeaderMiningInput {
    /// Header names extracted statically from the target's code,
    /// attributed to the origin whose code named them (`None` =
    /// unknown origin, tested everywhere). Names from one origin
    /// are never tested on another: internal names do not leak
    /// across in-scope tenants.
    pub static_names: Vec<(Option<String>, String)>,
    /// Header names from an operator-supplied local wordlist file.
    pub user_names: Vec<String>,
}

struct Candidate {
    name: String,
    family: String,
    provenance: &'static str,
}

/// Standard or dangerous names never mined: hop-by-hop and framing
/// headers would corrupt the request, credential headers are the
/// auth lane's business, and negotiation/conditional headers change
/// responses legitimately (pure differential noise).
fn never_mine(lower: &str) -> bool {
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

fn build_candidates(
    input: &HeaderMiningInput,
    origin: &str,
    auth_names: &BTreeSet<String>,
    cap: usize,
) -> (Vec<Candidate>, bool) {
    let families: std::collections::BTreeMap<String, &'static str> = wordlists::headers()
        .iter()
        .map(|e| (e.name.to_ascii_lowercase(), e.family))
        .collect();
    let core_family = |name: &str| {
        families
            .get(&name.to_ascii_lowercase())
            .copied()
            .unwrap_or("generic")
    };
    let mut truncated = false;
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let mut push = |name: &str,
                    family: &str,
                    provenance: &'static str,
                    out: &mut Vec<Candidate>,
                    truncated: &mut bool| {
        let lower = name.to_ascii_lowercase();
        if !wordlists::is_header_token(name)
            || never_mine(&lower)
            || auth_names.contains(&lower)
            || seen.contains(&lower)
        {
            return;
        }
        if out.len() >= cap {
            *truncated = true;
            return;
        }
        seen.insert(lower);
        out.push(Candidate {
            name: name.to_owned(),
            family: family.to_owned(),
            provenance,
        });
    };
    for (name_origin, name) in &input.static_names {
        if name_origin.as_deref().is_some_and(|o| o != origin) {
            continue;
        }
        let family = core_family(name);
        push(name, family, "static-extraction", &mut out, &mut truncated);
    }
    for name in &input.user_names {
        let family = core_family(name);
        push(name, family, "user-wordlist", &mut out, &mut truncated);
    }
    for entry in wordlists::headers() {
        push(
            entry.name,
            entry.family,
            entry.provenance,
            &mut out,
            &mut truncated,
        );
    }
    (out, truncated)
}

/// Response fingerprint with volatile noise removed: canary values,
/// digit runs (timestamps, counters), long hex/UUID tokens. Status,
/// content type, redirect target and normalized body must all match
/// a baseline fingerprint for a candidate to count as "no change".
fn fingerprint(response: &ProbeResponse, candidate_name: Option<&str>) -> String {
    let body = response.text();
    let mut normalized = String::with_capacity(body.len());
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_alphanumeric() {
            // Collapse digit runs and long hex/UUID-shaped tokens
            // (request ids, nonces, CSRF values) to one marker.
            let mut run = String::new();
            run.push(c);
            while chars
                .peek()
                .is_some_and(|n| n.is_ascii_alphanumeric() || *n == '-')
            {
                run.push(chars.next().unwrap());
            }
            let hexish = run.len() >= 16 && run.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
            if run.bytes().all(|b| b.is_ascii_digit()) || hexish {
                normalized.push('#');
            } else {
                normalized.push_str(&run);
            }
        } else {
            normalized.push(c);
        }
    }
    if let Some(name) = candidate_name {
        // A page echoing request header names must not make every
        // candidate look different from the baseline.
        normalized = normalized.replace(name, "HEADER");
        normalized = normalized.replace(&name.to_ascii_lowercase(), "HEADER");
    }
    for needle in [CANARY, "revweb-canary.invalid", "/revweb-canary-7f3a9c"] {
        normalized = normalized.replace(needle, "CANARY");
    }
    let location = response
        .headers
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .replace(CANARY, "CANARY");
    format!(
        "{}|{}|{}|{}",
        response.status.as_u16(),
        response.content_type(),
        location,
        normalized
    )
}

fn severity(family: &str) -> Severity {
    match family {
        "identity" | "override" => Severity::Medium,
        _ => Severity::Low,
    }
}

/// Per-origin mining plan: target, candidate cap and the reserved
/// request ceiling (see the sub-budget in `active::run_active_scan_mining`).
pub(super) struct MiningPlan<'a> {
    pub url: &'a str,
    pub origin: &'a str,
    pub cap: usize,
    pub request_ceiling: usize,
}

/// Mine one origin URL. Returns confirmed differential findings.
pub(super) async fn check_header_mining(
    client: &ProbeClient<'_>,
    plan: &MiningPlan<'_>,
    input: &HeaderMiningInput,
    auth_names: &BTreeSet<String>,
    session: SessionId,
) -> Vec<Finding> {
    let (url, request_ceiling) = (plan.url, plan.request_ceiling);
    let (candidates, truncated) = build_candidates(input, plan.origin, auth_names, plan.cap);
    if truncated {
        // The cap cut the candidate list: coverage must not read
        // as a complete negative.
        client.inconclusive("header_mining");
    }
    let over_ceiling = |client: &ProbeClient<'_>| {
        client.stopped() || client.coverage().requests >= request_ceiling
    };
    let Some((mut baselines, mut baseline_obs)) =
        baseline_and_control(client, url, request_ceiling).await
    else {
        return Vec::new();
    };

    let mut findings = Vec::new();
    for (index, candidate) in candidates.into_iter().enumerate() {
        if over_ceiling(client) {
            client.inconclusive("header_mining");
            break;
        }
        // Periodic re-baseline: content drift mid-run must not turn
        // every later candidate into a confirmed difference.
        if index > 0 && index % 32 == 0 {
            match client
                .get_with_header(url, true, "Cache-Control", "no-cache")
                .await
            {
                Some(response) if response.status.as_u16() != 429 => {
                    baselines = [fingerprint(&response, None)].into();
                    baseline_obs = Some(response.observation("baseline", &response.text()));
                }
                _ => {
                    client.inconclusive("header_mining");
                    break;
                }
            }
        }
        let value = canary_value(&candidate.name, &candidate.family);
        let Some(first) = client
            .get_with_header(url, true, &candidate.name, value)
            .await
        else {
            continue;
        };
        if first.status.as_u16() == 429 {
            // Rate-limited: stop mining this origin entirely rather
            // than pushing through a WAF/lockout signal.
            client.inconclusive("header_mining");
            break;
        }
        if first.status.as_u16() == 503 {
            // A candidate crashing the backend is inconclusive,
            // never a clean negative.
            client.inconclusive("header_mining");
            continue;
        }
        let first_print = fingerprint(&first, Some(&candidate.name));
        if baselines.contains(&first_print) {
            continue;
        }
        // Unit confirmation: the same difference must reproduce.
        let Some(confirm) = client
            .get_with_header(url, true, &candidate.name, value)
            .await
        else {
            client.inconclusive("header_mining");
            continue;
        };
        if confirm.status.as_u16() == 429 {
            client.inconclusive("header_mining");
            break;
        }
        if fingerprint(&confirm, Some(&candidate.name)) != first_print {
            continue;
        }
        findings.push(confirmed_finding(
            session,
            url,
            &candidate,
            baseline_obs.as_ref(),
            &first,
            &confirm,
        ));
    }
    findings
}

/// Repeated baseline plus negative control. `None` (already
/// recorded inconclusive) when the baseline is unstable, the
/// control header changes the response, or 429/budget intervenes.
async fn baseline_and_control(
    client: &ProbeClient<'_>,
    url: &str,
    request_ceiling: usize,
) -> Option<(BTreeSet<String>, Option<webrev_core::ResponseObservation>)> {
    let over_ceiling = |client: &ProbeClient<'_>| {
        client.stopped() || client.coverage().requests >= request_ceiling
    };
    // Repeated baseline: an unstable baseline makes every
    // differential meaningless, so the origin is inconclusive.
    let mut baselines = BTreeSet::new();
    let mut baseline_obs = None;
    for _ in 0..3 {
        if over_ceiling(client) {
            client.inconclusive("header_mining");
            return None;
        }
        // Baseline and candidates all carry Cache-Control: no-cache
        // so a shared cache is asked not to store mining responses.
        match client
            .get_with_header(url, true, "Cache-Control", "no-cache")
            .await
        {
            Some(response) if response.status.as_u16() == 429 => {
                client.inconclusive("header_mining");
                return None;
            }
            Some(response) => {
                baselines.insert(fingerprint(&response, None));
                baseline_obs = Some(response.observation("baseline", &response.text()));
            }
            None => {
                client.inconclusive("header_mining");
                return None;
            }
        }
    }
    if baselines.len() != 1 {
        client.inconclusive("header_mining");
        return None;
    }
    // Negative control: an unknown header must change nothing. If
    // it does (WAF reacting to unknown headers, header echo page),
    // every candidate would false-positive: inconclusive origin.
    if over_ceiling(client) {
        client.inconclusive("header_mining");
        return None;
    }
    match client
        .get_with_header(url, true, "X-Revweb-Control-7f3a9c", CANARY)
        .await
    {
        Some(control)
            if control.status.as_u16() != 429
                && baselines.contains(&fingerprint(&control, Some("X-Revweb-Control-7f3a9c"))) => {}
        _ => {
            client.inconclusive("header_mining");
            return None;
        }
    }

    Some((baselines, baseline_obs))
}

/// Safest URL to mine on an origin: shallowest path, no query
/// string (never repeat query credentials hundreds of times), not
/// a static asset. `None` when every endpoint is unsuitable.
pub(super) fn mining_url_for(endpoints: &[&webrev_core::Endpoint], origin: &str) -> Option<String> {
    endpoints
        .iter()
        .filter(|ep| super::urls::origin_of(&ep.url).as_deref() == Some(origin))
        .filter(|ep| !super::access::has_query_credentials(&ep.url))
        .min_by_key(|ep| {
            let url = reqwest::Url::parse(&ep.url).ok();
            let path = url.as_ref().map_or("", reqwest::Url::path);
            let asset = [
                ".js", ".css", ".png", ".jpg", ".svg", ".ico", ".woff", ".woff2", ".map", ".json",
                ".xml", ".txt",
            ]
            .iter()
            .any(|ext| path.to_ascii_lowercase().ends_with(ext));
            (
                usize::from(ep.url.contains('?')),
                usize::from(asset),
                path.matches('/').count(),
                ep.url.len(),
            )
        })
        .map(|ep| ep.url.clone())
}

fn confirmed_finding(
    session: SessionId,
    url: &str,
    candidate: &Candidate,
    baseline_obs: Option<&webrev_core::ResponseObservation>,
    first: &ProbeResponse,
    confirm: &ProbeResponse,
) -> Finding {
    let reflected = first.text().contains(CANARY)
        || first
            .headers
            .values()
            .any(|v| v.to_str().is_ok_and(|v| v.contains(CANARY)));
    let finding = vuln_finding(
        session,
        url,
        format!(
            "header mining: {} ({}, via {}) changes the response{}",
            candidate.name,
            candidate.family,
            candidate.provenance,
            if reflected { ", canary reflected" } else { "" }
        ),
        if reflected {
            Confidence::Medium
        } else {
            Confidence::Low
        },
        if first.status.as_u16() >= 400 {
            Severity::Low
        } else {
            severity(&candidate.family)
        },
    );
    let mut observations = Vec::new();
    if let Some(obs) = baseline_obs {
        observations.push(obs.clone());
    }
    observations.push(first.observation("candidate", &first.text()));
    observations.push(confirm.observation("confirmation", &confirm.text()));
    attach(
        finding,
        "header_mining",
        Some(&candidate.name),
        EvidenceVerdict::Signal,
        observations,
        "Differential signal only: the target reacts to this header, \
         which is not by itself proof of identity trust, debug exposure \
         or cache poisoning. Confirm manually before reporting.",
    )
}

/// Cap on origins mined in one scan (see `MAX_MINING_ORIGINS`).
pub(super) fn mining_origin_cap() -> usize {
    MAX_MINING_ORIGINS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidates_static_first_then_user_then_core() {
        let input = HeaderMiningInput {
            static_names: vec![(None, "X-Custom-Trust".into()), (None, "Host".into())],
            user_names: vec!["X-User-List".into(), "x-custom-trust".into()],
        };
        let (candidates, _) = build_candidates(&input, "https://app.test", &BTreeSet::new(), 10);
        assert_eq!(candidates[0].name, "X-Custom-Trust");
        assert_eq!(candidates[0].provenance, "static-extraction");
        assert_eq!(candidates[1].name, "X-User-List");
        assert_eq!(candidates[2].name, "X-Internal-User-Id");
        assert!(candidates.iter().all(|c| c.name != "Host"));
    }

    #[test]
    fn auth_names_are_never_mined() {
        let auth: BTreeSet<String> = ["x-internal-user-id".into()].into();
        let (candidates, _) =
            build_candidates(&HeaderMiningInput::default(), "https://app.test", &auth, 5);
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
