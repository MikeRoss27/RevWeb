//! Scoped active assessment with shared request limits and explicit proof tiers.
mod access;
mod bola;
mod bola_diff;
mod client;
mod crlf;
mod destructive;
mod evidence;
mod expression;
mod graphql;
mod header_mining;
mod headers;
mod injection;
mod mcp;
mod origin;
mod pollution;
mod ssrf;
mod takeover;
mod targets;
mod timing;
mod transport;
mod traversal;
mod urls;
mod ws_replay;
pub use bola::{bola_candidates, run_bola_scan, BolaCandidate};
pub(crate) use destructive::destructive_keyword;
pub use header_mining::HeaderMiningInput;
pub use targets::active_targets;
pub use ws_replay::{
    run_ws_replay_scan, ws_frame_candidates, WsDirection, WsFrameCandidate, WsMutation,
    MAX_WS_REPLAY_FRAMES,
};
#[cfg(test)]
mod integration_tests;
#[cfg(test)]
mod tests;

use access::{check_idor, has_query_credentials};
use crlf::check_crlf;
use expression::check_expressions;
use futures::stream::{FuturesUnordered, StreamExt};
use graphql::{check_graphql_introspection, is_graphql_endpoint};
use header_mining::{check_header_mining, mining_origin_cap, mining_url_for, MiningPlan};
use injection::{check_open_redirect, check_param_fuzz, redirect_parameter};
use mcp::{check_mcp_tool_exposure, is_mcp_endpoint};
use origin::{check_cors, check_origin};
use pollution::check_prototype_pollution;
use ssrf::{check_ssrf, has_url_param};
use std::collections::{BTreeMap, BTreeSet};
use takeover::check_subdomain_takeover;
use timing::check_timing_injection;
use tokio_util::sync::CancellationToken;
use transport::ProbeClient;
use traversal::{check_path_traversal, has_file_param};
use urls::{has_identifier_segment, looks_like_api_endpoint, origin_of, query_parameters};
use webrev_core::{
    Confidence, Endpoint, Finding, FindingKind, Method, OpsecConfig, Provenance, Result, Scope,
    SessionId, Source, WebrevError,
};

const MAX_TARGETS_PER_CHECK: usize = 15;

/// GET-shaped checks only; GET handlers themselves may have side effects.
/// Each run includes a `ScanCoverage` record, even if no weakness was observed.
pub async fn run_active_scan(
    opsec: &OpsecConfig,
    scope: &Scope,
    session: SessionId,
    endpoints: &[Endpoint],
    cancel: CancellationToken,
) -> Result<Vec<Finding>> {
    run_active_scan_mining(
        opsec,
        scope,
        session,
        endpoints,
        &HeaderMiningInput::default(),
        cancel,
    )
    .await
}

/// Like [`run_active_scan`], with statically extracted / operator
/// wordlist header names for the opt-in header-mining check
/// (`opsec.active.header_mining`, off by default).
#[allow(clippy::too_many_lines)] // orchestration: origins/endpoints/checks wiring
pub async fn run_active_scan_mining(
    opsec: &OpsecConfig,
    scope: &Scope,
    session: SessionId,
    endpoints: &[Endpoint],
    mining: &HeaderMiningInput,
    cancel: CancellationToken,
) -> Result<Vec<Finding>> {
    if opsec.egress.proxy.is_none() && !opsec.egress.allow_direct {
        return Err(WebrevError::Config(
            "egress policy forbids direct connections but no proxy is configured".into(),
        ));
    }
    let client = ProbeClient::new(opsec, scope, cancel)?;
    let mut findings = Vec::new();
    let mut origins = BTreeSet::new();
    let mut api_by_origin = BTreeMap::new();
    let eligible = scoped_endpoints(scope, &client, endpoints);
    for ep in &eligible {
        let Some(origin) = origin_of(&ep.url) else {
            continue;
        };
        if looks_like_api_endpoint(&ep.url) {
            api_by_origin
                .entry(origin.clone())
                .or_insert_with(|| ep.url.clone());
        }
        origins.insert(origin);
    }
    // Parallelism (PERF-5): checks for different origins/endpoints run
    // concurrently, bounded by `max_concurrency` both as task window
    // here and as wire semaphore + global pacing gate in ProbeClient.
    // Budget slots are allocated deterministically up front (same order
    // and caps as the old serial scan), and findings are reassembled in
    // origin/endpoint order, so the report does not depend on timing.
    let degree = opsec.max_concurrency.max(1);
    let origins: Vec<String> = origins.into_iter().collect();
    if origins.len() > MAX_TARGETS_PER_CHECK {
        client.update(|c| c.target_limit_reached = true);
    }
    let origin_work: Vec<_> = origins
        .iter()
        .enumerate()
        .map(|(index, origin)| {
            (
                origin.clone(),
                api_by_origin.get(origin).cloned(),
                index < MAX_TARGETS_PER_CHECK,
            )
        })
        .collect();
    findings.extend(
        run_windowed(degree, origin_work, |(origin, api_url, takeover)| {
            let client = &client;
            async move {
                let mut found_all = Vec::new();
                if client.stopped() {
                    return found_all;
                }
                let found = client
                    .recorded("origin", check_origin(client, &origin, session), |f| {
                        f.len()
                    })
                    .await;
                found_all.extend(found);
                if let Some(url) = &api_url {
                    let found = client
                        .recorded("api_cors", check_cors(client, url, session), |f| {
                            usize::from(f.is_some())
                        })
                        .await;
                    found_all.extend(found);
                }
                if takeover && !client.stopped() {
                    let found = client
                        .recorded(
                            "subdomain_takeover",
                            check_subdomain_takeover(client, &origin, session),
                            |f| usize::from(f.is_some()),
                        )
                        .await;
                    found_all.extend(found);
                }
                found_all
            }
        })
        .await,
    );

    // Deterministic per-check budget allocation in endpoint order.
    let mut budget = Budget::default();
    let mut plans = Vec::with_capacity(eligible.len());
    for ep in &eligible {
        let all_params = query_parameters(&ep.url);
        let params: Vec<(String, String)> = all_params
            .iter()
            .take(opsec.active.max_parameters)
            .cloned()
            .collect();
        if params.len() != all_params.len() {
            client.update(|c| c.parameter_limit_reached = true);
        }
        let plan = Plan::allocate(&mut budget, opsec, &ep.url, &params);
        if plan.denied {
            client.update(|c| c.target_limit_reached = true);
        }
        plans.push((ep.url.clone(), params, plan));
    }
    findings.extend(
        run_windowed(degree, plans, |(url, params, plan)| {
            let client = &client;
            async move {
                if client.stopped() {
                    return Vec::new();
                }
                let mut found = classic_checks(client, opsec, &url, &params, &plan, session).await;
                found.extend(recon_checks(client, &url, &params, &plan, session).await);
                found
            }
        })
        .await,
    );
    // Header mining runs last, sequentially per origin, under a
    // reserved sub-budget (half the shared request budget from
    // here) so it can neither starve the classic checks nor make
    // slot allocation timing-dependent.
    if opsec.active.header_mining {
        if origins.len() > mining_origin_cap() {
            client.update(|c| c.target_limit_reached = true);
        }
        let ceiling = client
            .coverage()
            .requests
            .saturating_add(opsec.active.max_requests / 2);
        let auth_names: BTreeSet<String> = opsec
            .auth
            .effective_headers()
            .iter()
            .map(|(name, _)| name.to_ascii_lowercase())
            .collect();
        for origin in origins.iter().take(mining_origin_cap()) {
            let Some(url) = mining_url_for(&eligible, origin) else {
                client.not_selected("header_mining");
                continue;
            };
            let found = client
                .recorded(
                    "header_mining",
                    check_header_mining(
                        &client,
                        &MiningPlan {
                            url: &url,
                            origin,
                            cap: opsec.active.header_mining_max_candidates,
                            request_ceiling: ceiling,
                        },
                        mining,
                        &auth_names,
                        session,
                    ),
                    std::vec::Vec::len,
                )
                .await;
            findings.extend(found);
        }
    }
    for check in [
        "origin",
        "api_cors",
        "subdomain_takeover",
        "open_redirect",
        "parameter_fuzz",
        "template_arithmetic",
        "anonymous_access",
        "crlf_injection",
        "path_traversal",
        "ssrf_signal",
        "prototype_pollution",
        "graphql_introspection",
        "timing_injection",
        "mcp_tool_exposure",
        "header_mining",
    ] {
        if !client.coverage().checks.contains_key(check) {
            client.not_selected(check);
        }
    }
    let record = coverage_finding(session, client.coverage());
    findings.push(record);
    Ok(findings)
}

/// Per-check target counters, so each check is independently capped at
/// `MAX_TARGETS_PER_CHECK` across the whole scan.
#[derive(Default)]
struct Budget {
    fuzz: usize,
    redirects: usize,
    access: usize,
    expressions: usize,
    traversal: usize,
    crlf: usize,
    ssrf: usize,
    pollution: usize,
    graphql: usize,
    timing: usize,
    mcp: usize,
}

/// Which checks one endpoint may run, allocated from the shared budget
/// in deterministic endpoint order before any parallelism starts.
#[derive(Default, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)] // per-check budget plan flags
struct Plan {
    redirects: bool,
    fuzz: bool,
    expressions: bool,
    timing: bool,
    access: bool,
    crlf: bool,
    traversal: bool,
    ssrf: bool,
    pollution: bool,
    graphql: bool,
    mcp: bool,
    /// A wanted check was denied by its per-check cap.
    denied: bool,
}

impl Plan {
    fn allocate(
        budget: &mut Budget,
        opsec: &OpsecConfig,
        url: &str,
        params: &[(String, String)],
    ) -> Self {
        fn take(counter: &mut usize, denied: &mut bool) -> bool {
            if *counter < MAX_TARGETS_PER_CHECK {
                *counter += 1;
                true
            } else {
                *denied = true;
                false
            }
        }
        let mut plan = Plan::default();
        if redirect_parameter(params).is_some() {
            plan.redirects = take(&mut budget.redirects, &mut plan.denied);
        }
        if !params.is_empty() {
            plan.fuzz = take(&mut budget.fuzz, &mut plan.denied);
            plan.expressions = take(&mut budget.expressions, &mut plan.denied);
            if opsec.active.allow_timing_probes {
                plan.timing = take(&mut budget.timing, &mut plan.denied);
            }
            plan.crlf = take(&mut budget.crlf, &mut plan.denied);
            if has_file_param(params) {
                plan.traversal = take(&mut budget.traversal, &mut plan.denied);
            }
            if has_url_param(params) {
                plan.ssrf = take(&mut budget.ssrf, &mut plan.denied);
            }
        }
        if !opsec.auth.is_empty() && has_identifier_segment(url) && !has_query_credentials(url) {
            plan.access = take(&mut budget.access, &mut plan.denied);
        }
        plan.pollution = take(&mut budget.pollution, &mut plan.denied);
        if is_graphql_endpoint(url) {
            plan.graphql = take(&mut budget.graphql, &mut plan.denied);
        }
        if is_mcp_endpoint(url) {
            plan.mcp = take(&mut budget.mcp, &mut plan.denied);
        }
        plan
    }
}

/// Run `work` over `items` with at most `degree` futures in flight,
/// returning findings flattened in item order.
async fn run_windowed<T, F, Fut>(degree: usize, items: Vec<T>, mut work: F) -> Vec<Finding>
where
    F: FnMut(T) -> Fut,
    Fut: std::future::Future<Output = Vec<Finding>>,
{
    let mut pending = items.into_iter().enumerate();
    let mut in_flight = FuturesUnordered::new();
    let mut done: BTreeMap<usize, Vec<Finding>> = BTreeMap::new();
    loop {
        while in_flight.len() < degree {
            let Some((seq, item)) = pending.next() else {
                break;
            };
            let fut = work(item);
            in_flight.push(async move { (seq, fut.await) });
        }
        let Some((seq, findings)) = in_flight.next().await else {
            break;
        };
        done.insert(seq, findings);
    }
    done.into_values().flatten().collect()
}

/// The original SQLi/XSS/open-redirect/SSTI/IDOR checks for one endpoint.
async fn classic_checks(
    client: &ProbeClient<'_>,
    opsec: &OpsecConfig,
    url: &str,
    params: &[(String, String)],
    plan: &Plan,
    session: SessionId,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    if plan.redirects {
        if let Some(index) = redirect_parameter(params) {
            let found = client
                .recorded(
                    "open_redirect",
                    check_open_redirect(client, url, index, &params[index].0, session),
                    |f| usize::from(f.is_some()),
                )
                .await;
            findings.extend(found);
        }
    }
    if plan.fuzz {
        let found = client
            .recorded(
                "parameter_fuzz",
                check_param_fuzz(client, url, params, session),
                Vec::len,
            )
            .await;
        findings.extend(found);
    }
    if plan.expressions && !client.stopped() {
        let found = client
            .recorded(
                "template_arithmetic",
                check_expressions(client, url, params, session),
                Vec::len,
            )
            .await;
        findings.extend(found);
    }
    if plan.timing && !client.stopped() {
        let found = client
            .recorded(
                "timing_injection",
                check_timing_injection(client, url, params, session),
                Vec::len,
            )
            .await;
        findings.extend(found);
    }
    if !opsec.auth.is_empty() && has_identifier_segment(url) && has_query_credentials(url) {
        client.update(|c| c.skipped_query_auth += 1);
    }
    if plan.access && !client.stopped() {
        let found = client
            .recorded("anonymous_access", check_idor(client, url, session), |f| {
                usize::from(f.is_some())
            })
            .await;
        findings.extend(found);
    }
    findings
}

/// The recon-style checks (CRLF, traversal, SSRF signal, prototype pollution,
/// GraphQL introspection) for one endpoint, each capped independently.
async fn recon_checks(
    client: &ProbeClient<'_>,
    url: &str,
    params: &[(String, String)],
    plan: &Plan,
    session: SessionId,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    if plan.crlf && !client.stopped() {
        let found = client
            .recorded(
                "crlf_injection",
                check_crlf(client, url, params, session),
                Vec::len,
            )
            .await;
        findings.extend(found);
    }
    if plan.traversal && !client.stopped() {
        let found = client
            .recorded(
                "path_traversal",
                check_path_traversal(client, url, params, session),
                Vec::len,
            )
            .await;
        findings.extend(found);
    }
    if plan.ssrf && !client.stopped() {
        let found = client
            .recorded(
                "ssrf_signal",
                check_ssrf(client, url, params, session),
                Vec::len,
            )
            .await;
        findings.extend(found);
    }
    if plan.pollution && !client.stopped() {
        let found = client
            .recorded(
                "prototype_pollution",
                check_prototype_pollution(client, url, session),
                |f| usize::from(f.is_some()),
            )
            .await;
        findings.extend(found);
    }
    if plan.graphql && !client.stopped() {
        let found = client
            .recorded(
                "graphql_introspection",
                check_graphql_introspection(client, url, session),
                Vec::len,
            )
            .await;
        findings.extend(found);
    }
    if plan.mcp && !client.stopped() {
        let found = client
            .recorded(
                "mcp_tool_exposure",
                check_mcp_tool_exposure(client, url, session),
                |f| usize::from(f.is_some()),
            )
            .await;
        findings.extend(found);
    }
    findings
}

fn scoped_endpoints<'a>(
    scope: &Scope,
    client: &ProbeClient<'_>,
    endpoints: &'a [Endpoint],
) -> Vec<&'a Endpoint> {
    let mut seen = BTreeSet::new();
    endpoints
        .iter()
        .filter(|ep| {
            let valid = reqwest::Url::parse(&ep.url).is_ok_and(|url| {
                matches!(url.scheme(), "http" | "https")
                    && url.username().is_empty()
                    && url.password().is_none()
            });
            if !valid {
                client.update(|c| c.out_of_scope += 1);
                return false;
            }
            if !scope.allows(&ep.url) {
                client.update(|c| c.out_of_scope += 1);
                return false;
            }
            if !matches!(ep.method, Method::Get | Method::Unknown) {
                client.update(|c| c.skipped_methods += 1);
                return false;
            }
            if destructive_keyword(&ep.url).is_some() {
                client.refuse_destructive();
                return false;
            }
            seen.insert(ep.url.clone())
        })
        .collect()
}

fn coverage_finding(session: SessionId, coverage: webrev_core::ActiveCoverage) -> Finding {
    let state = if coverage.complete() {
        "completed selected checks"
    } else {
        "incomplete / no clean verdict"
    };
    let mut record = Finding::new(session, FindingKind::ScanCoverage, None,
        format!("active coverage: {state}; {} / {} requests, {} responses, {} transport errors, {} HTTP refused, {} scope refused, {} oversized, {} method skips, {} query-auth skips; cancelled={}, budget_exhausted={}, target_limit={}, parameter_limit={}",
            coverage.requests, coverage.request_limit, coverage.responses, coverage.transport_errors,
            coverage.refused_responses, coverage.out_of_scope, coverage.oversized_responses, coverage.skipped_methods, coverage.skipped_query_auth, coverage.cancelled,
            coverage.budget_exhausted, coverage.target_limit_reached, coverage.parameter_limit_reached),
        Confidence::High, Provenance::new(Source::Active, None));
    record.status = if coverage.complete() {
        webrev_core::FindingStatus::Observed
    } else {
        webrev_core::FindingStatus::Inconclusive
    };
    record.detectors.push("active_coverage".into());
    record.justification = state.into();
    record.coverage = Some(Box::new(coverage));
    record
}
