//! Shared differential engine for opt-in wordlist mining
//! (header mining tranche 1, parameter mining tranche 2).
//!
//! Candidates, in order: names extracted statically from the
//! target's own code, operator-supplied local wordlist names, then
//! the embedded curated core. Each candidate is sent once, unitarily,
//! with a benign canary value against a repeated baseline plus a
//! negative control; a difference is only a finding after a unit
//! confirmation repeat. The shared active request budget, scope
//! gate, auth-origin rule and pacing all come from [`ProbeClient`];
//! a 429 stops the check for that origin outright.
//!
//! Unitary, not batched: grouping several names per request
//! (Param Miner style) would cut a 128-candidate origin from
//! ~135 GETs to ~20, but one typed/validating name in a packet
//! (a 400 for `page=<canary>`, a redirect winner, a format switch)
//! masks every other name in it, so a silent packet could never be
//! reported as a clean negative and bisection would still need the
//! unit confirmation. The candidate cap is the budget lever instead.
//!
//! A changed response is a signal, not proof of exploitability:
//! findings carry `Signal` evidence and say so.

use super::client::vuln_finding;
use super::evidence::attach;
use super::transport::{ProbeClient, ProbeResponse};
use crate::wordlists::WordlistEntry;
use std::collections::BTreeSet;
use webrev_core::{
    Confidence, Endpoint, EvidenceVerdict, Finding, OpsecConfig, SessionId, Severity,
};

/// Benign canary value. Unique enough to spot reflection, shaped
/// like an ordinary identifier so identity-shaped names accept it.
pub(super) const CANARY: &str = "revweb-canary-7f3a9c";

/// Origins mined per scan, per check. Mining is the most
/// request-hungry check; the candidate cap and shared budget bound
/// it further.
const MAX_MINING_ORIGINS: usize = 5;

/// Operator/target-derived candidate names for one mining check.
#[derive(Debug, Default, Clone)]
pub struct MiningInput {
    /// Names extracted statically from the target's code, attributed
    /// to the origin whose code named them (`None` = unknown origin,
    /// tested everywhere). Names from one origin are never tested on
    /// another: internal names do not leak across in-scope tenants.
    pub static_names: Vec<(Option<String>, String)>,
    /// Names from an operator-supplied local wordlist file.
    pub user_names: Vec<String>,
}

/// Header-mining candidates (tranche 1 name, kept for callers).
pub type HeaderMiningInput = MiningInput;
/// Parameter-mining candidates (tranche 2).
pub type ParamMiningInput = MiningInput;

/// Both mining checks' candidate inputs for one scan.
#[derive(Debug, Default, Clone)]
pub struct MiningInputs {
    /// Header-mining candidates.
    pub headers: HeaderMiningInput,
    /// Parameter-mining candidates.
    pub params: ParamMiningInput,
}

pub(super) struct Candidate {
    pub name: String,
    pub family: String,
    pub provenance: &'static str,
}

/// How one mining check builds and filters its candidates.
pub(super) struct CandidateRules {
    /// Embedded curated core, in priority order.
    pub core: &'static [WordlistEntry],
    /// Token validation for static/user names (core is pre-validated
    /// but checked anyway: data files are not trusted blindly).
    pub is_token: fn(&str) -> bool,
    /// Standard/dangerous names never mined (original case:
    /// parameter segmenting needs camelCase boundaries).
    pub never_mine: fn(&str) -> bool,
    /// Dedup key: headers fold case, parameter names do not.
    pub dedup_key: fn(&str) -> String,
    /// Extra names never mined, already dedup-key shaped (mission
    /// auth header names for header mining; empty for parameters).
    pub excluded: BTreeSet<String>,
}

pub(super) fn build_candidates(
    input: &MiningInput,
    origin: &str,
    rules: &CandidateRules,
    cap: usize,
) -> (Vec<Candidate>, bool) {
    let families: std::collections::BTreeMap<String, &'static str> = rules
        .core
        .iter()
        .map(|e| ((rules.dedup_key)(e.name), e.family))
        .collect();
    let core_family = |name: &str| {
        families
            .get(&(rules.dedup_key)(name))
            .copied()
            .unwrap_or("generic")
    };
    let mut truncated = false;
    let mut seen = BTreeSet::new();
    let mut out: Vec<Candidate> = Vec::new();
    let mut push = |name: &str, family: &str, provenance: &'static str| {
        let key = (rules.dedup_key)(name);
        if !(rules.is_token)(name)
            || (rules.never_mine)(name)
            || rules.excluded.contains(&key)
            || seen.contains(&key)
        {
            return;
        }
        if out.len() >= cap {
            truncated = true;
            return;
        }
        seen.insert(key);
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
        push(name, family, "static-extraction");
    }
    for name in &input.user_names {
        let family = core_family(name);
        push(name, family, "user-wordlist");
    }
    for entry in rules.core {
        push(entry.name, entry.family, entry.provenance);
    }
    (out, truncated)
}

/// Response fingerprint with volatile noise removed: canary values,
/// digit runs (timestamps, counters), long hex/UUID tokens. Status,
/// content type, redirect target and normalized body must all match
/// a baseline fingerprint for a candidate to count as "no change".
/// The candidate name itself is normalized away so a page echoing
/// request names does not make every candidate look different; a
/// page echoing name *and value* still differs from the baseline,
/// which is what the negative control catches.
pub(super) fn fingerprint(response: &ProbeResponse, candidate_name: Option<&str>) -> String {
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
        normalized = normalized.replace(name, "NAME");
        normalized = normalized.replace(&name.to_ascii_lowercase(), "NAME");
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
    let location = match candidate_name {
        Some(name) => location.replace(name, "NAME"),
        None => location,
    };
    format!(
        "{}|{}|{}|{}",
        response.status.as_u16(),
        response.content_type(),
        location,
        normalized
    )
}

/// Severity by impact family, shared by both checks: a name that
/// can carry identity, routing or file selection outranks a debug
/// switch or a generic name. A candidate answered 4xx is downgraded
/// to `Low` by the caller (validation noise is a weak signal).
fn severity(family: &str) -> Severity {
    match family {
        "identity" | "override" | "redirect" | "file" => Severity::Medium,
        _ => Severity::Low,
    }
}

/// Per-origin mining plan: target, candidate cap and the reserved
/// request ceiling (see the shared mining sub-budget in
/// `active::run_active_scan_mining`).
pub(super) struct MiningPlan<'a> {
    pub url: &'a str,
    pub origin: &'a str,
    pub cap: usize,
    pub request_ceiling: usize,
}

/// How one mining check talks to the target. Implementations send
/// exactly one GET per call through [`ProbeClient`]; the engine owns
/// baseline/control/candidate/confirmation sequencing, budgets and
/// coverage, so the two checks cannot drift apart on safety rails.
pub(super) trait MiningProbe {
    /// Coverage/evidence check name (`header_mining`, `param_mining`).
    const CHECK: &'static str;
    /// Finding label prefix (`header mining`, `param mining`).
    const LABEL: &'static str;
    /// What a confirmed difference does not prove, for the evidence.
    const DISCLAIMER: &'static str;

    /// Plain mined URL, no candidate material.
    async fn baseline(&self) -> Option<ProbeResponse>;
    /// Negative control: an unknown name with the canary value. Its
    /// name, for fingerprint normalization.
    async fn control(&self) -> Option<(ProbeResponse, &'static str)>;
    /// One candidate with its benign canary value. `None` is a
    /// transport failure, or a refusal the implementation already
    /// recorded inconclusive (e.g. destructive-guard hit).
    async fn candidate(&self, candidate: &Candidate) -> Option<ProbeResponse>;
}

/// Mine one origin URL with `probe`. Returns confirmed findings.
pub(super) async fn run_mining<P: MiningProbe>(
    client: &ProbeClient<'_>,
    plan: &MiningPlan<'_>,
    probe: &P,
    candidates: Vec<Candidate>,
    truncated: bool,
    session: SessionId,
) -> Vec<Finding> {
    if truncated {
        // The cap cut the candidate list: coverage must not read
        // as a complete negative.
        client.inconclusive(P::CHECK);
    }
    let over_ceiling = |client: &ProbeClient<'_>| {
        client.stopped() || client.coverage().requests >= plan.request_ceiling
    };
    let Some((mut baselines, mut baseline_obs)) = baseline_and_control(client, plan, probe).await
    else {
        return Vec::new();
    };

    let mut findings = Vec::new();
    for (index, candidate) in candidates.into_iter().enumerate() {
        if over_ceiling(client) {
            client.inconclusive(P::CHECK);
            break;
        }
        // Periodic re-baseline: content drift mid-run must not turn
        // every later candidate into a confirmed difference.
        if index > 0 && index % 32 == 0 {
            match probe.baseline().await {
                // A 429/5xx re-baseline is not a new normal:
                // adopting it would manufacture a difference for
                // every later candidate.
                Some(response) if response.status.as_u16() < 500 => {
                    baseline_obs = Some(response.observation("baseline", &response.text()));
                    baselines = vec![response];
                }
                _ => {
                    client.inconclusive(P::CHECK);
                    break;
                }
            }
        }
        let Some(first) = probe.candidate(&candidate).await else {
            continue;
        };
        if first.status.as_u16() == 429 {
            // Rate-limited: stop mining this origin entirely rather
            // than pushing through a WAF/lockout signal.
            client.inconclusive(P::CHECK);
            break;
        }
        if first.status.as_u16() == 503 {
            // A candidate crashing the backend is inconclusive,
            // never a clean negative.
            client.inconclusive(P::CHECK);
            continue;
        }
        let first_print = fingerprint(&first, Some(&candidate.name));
        // The baseline is normalized with the candidate name too:
        // a name that occurs naturally in the baseline body
        // (`counter`, `ok`, `page`) must not manufacture a
        // difference by being replaced only on the candidate side.
        if baselines
            .iter()
            .any(|baseline| fingerprint(baseline, Some(&candidate.name)) == first_print)
        {
            continue;
        }
        // Unit confirmation: the same difference must reproduce.
        if over_ceiling(client) {
            client.inconclusive(P::CHECK);
            break;
        }
        let Some(confirm) = probe.candidate(&candidate).await else {
            client.inconclusive(P::CHECK);
            continue;
        };
        if confirm.status.as_u16() == 429 {
            client.inconclusive(P::CHECK);
            break;
        }
        if confirm.status.as_u16() == 503 {
            client.inconclusive(P::CHECK);
            continue;
        }
        if fingerprint(&confirm, Some(&candidate.name)) != first_print {
            continue;
        }
        findings.push(confirmed_finding::<P>(
            session,
            plan.url,
            &candidate,
            baseline_obs.as_ref(),
            &first,
            &confirm,
        ));
    }
    findings
}

/// Repeated baseline plus negative control. `None` (already
/// recorded inconclusive) when the baseline is unstable or 5xx,
/// the control changes the response, or 429/budget intervenes.
async fn baseline_and_control<P: MiningProbe>(
    client: &ProbeClient<'_>,
    plan: &MiningPlan<'_>,
    probe: &P,
) -> Option<(Vec<ProbeResponse>, Option<webrev_core::ResponseObservation>)> {
    let over_ceiling = |client: &ProbeClient<'_>| {
        client.stopped() || client.coverage().requests >= plan.request_ceiling
    };
    // Repeated baseline: an unstable baseline makes every
    // differential meaningless, so the origin is inconclusive.
    let mut baselines: Vec<ProbeResponse> = Vec::new();
    let mut baseline_obs = None;
    for _ in 0..3 {
        if over_ceiling(client) {
            client.inconclusive(P::CHECK);
            return None;
        }
        match probe.baseline().await {
            Some(response) if response.status.as_u16() == 429 => {
                client.inconclusive(P::CHECK);
                return None;
            }
            Some(response) if response.status.as_u16() >= 500 => {
                // Mining a down origin can only produce noise.
                client.inconclusive(P::CHECK);
                return None;
            }
            Some(response) => {
                baseline_obs = Some(response.observation("baseline", &response.text()));
                baselines.push(response);
            }
            None => {
                client.inconclusive(P::CHECK);
                return None;
            }
        }
    }
    let stable: BTreeSet<String> = baselines.iter().map(|b| fingerprint(b, None)).collect();
    if stable.len() != 1 {
        client.inconclusive(P::CHECK);
        return None;
    }
    // Negative control: an unknown name must change nothing. If it
    // does (WAF reacting to unknown names, echo page), every
    // candidate would false-positive: inconclusive origin.
    if over_ceiling(client) {
        client.inconclusive(P::CHECK);
        return None;
    }
    match probe.control().await {
        Some((control, control_name))
            if control.status.as_u16() != 429
                && baselines.iter().any(|baseline| {
                    fingerprint(baseline, Some(control_name))
                        == fingerprint(&control, Some(control_name))
                }) => {}
        _ => {
            client.inconclusive(P::CHECK);
            return None;
        }
    }

    Some((baselines, baseline_obs))
}

/// Safest URL to mine on an origin: shallowest path, no query
/// string preferred (never repeat query credentials hundreds of
/// times), not a static asset. `None` when every endpoint is
/// unsuitable (query credentials, or no endpoint on the origin).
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

fn confirmed_finding<P: MiningProbe>(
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
            "{}: {} ({}, via {}) changes the response{}",
            P::LABEL,
            candidate.name,
            candidate.family,
            candidate.provenance,
            if reflected { ", canary reflected" } else { "" }
        ),
        // Reflected canary = the name demonstrably reaches the
        // response; a bare difference could be validation or
        // routing noise. Neither is proof of impact (Signal).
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
        P::CHECK,
        Some(&candidate.name),
        EvidenceVerdict::Signal,
        observations,
        P::DISCLAIMER,
    )
}

/// Cap on origins mined in one scan, per check.
pub(super) fn mining_origin_cap() -> usize {
    MAX_MINING_ORIGINS
}

/// Run the enabled mining checks last, sequentially per origin,
/// under one reserved sub-budget: a shared absolute ceiling of
/// half the active request budget counted from here, so mining can
/// neither starve the classic checks (already done) nor make slot
/// allocation timing-dependent. With both checks enabled they
/// share that ceiling — header mining first, parameter mining
/// spends what is left — and the hard shared budget in
/// [`ProbeClient`] still caps the total.
pub(super) async fn run_mining_checks(
    client: &ProbeClient<'_>,
    opsec: &OpsecConfig,
    eligible: &[&Endpoint],
    origins: &[String],
    inputs: &MiningInputs,
    session: SessionId,
) -> Vec<Finding> {
    if !opsec.active.header_mining && !opsec.active.param_mining {
        return Vec::new();
    }
    if origins.len() > mining_origin_cap() {
        client.update(|c| c.target_limit_reached = true);
    }
    let ceiling = client
        .coverage()
        .requests
        .saturating_add(opsec.active.max_requests / 2);
    let mut findings = Vec::new();
    if opsec.active.header_mining {
        let auth_names: BTreeSet<String> = opsec
            .auth
            .effective_headers()
            .iter()
            .map(|(name, _)| name.to_ascii_lowercase())
            .collect();
        for origin in origins.iter().take(mining_origin_cap()) {
            let Some(url) = mining_url_for(eligible, origin) else {
                client.not_selected("header_mining");
                continue;
            };
            let plan = MiningPlan {
                url: &url,
                origin,
                cap: opsec.active.header_mining_max_candidates,
                request_ceiling: ceiling,
            };
            let found = client
                .recorded(
                    "header_mining",
                    super::header_mining::check_header_mining(
                        client,
                        &plan,
                        &inputs.headers,
                        &auth_names,
                        session,
                    ),
                    Vec::len,
                )
                .await;
            findings.extend(found);
        }
    }
    if opsec.active.param_mining {
        for origin in origins.iter().take(mining_origin_cap()) {
            let Some(url) = mining_url_for(eligible, origin) else {
                client.not_selected("param_mining");
                continue;
            };
            let plan = MiningPlan {
                url: &url,
                origin,
                cap: opsec.active.param_mining_max_candidates,
                request_ceiling: ceiling,
            };
            let found = client
                .recorded(
                    "param_mining",
                    super::param_mining::check_param_mining(client, &plan, &inputs.params, session),
                    Vec::len,
                )
                .await;
            findings.extend(found);
        }
    }
    findings
}
