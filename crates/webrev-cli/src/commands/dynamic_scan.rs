// crates/webrev-cli/src/commands/dynamic_scan.rs
//! `webrev dynamic`: drive headless Chromium for each in-scope seed.

#[cfg(feature = "browser")]
use super::{build_mission, cancel_on_ctrl_c, scan_outcome, write_session_report};
use crate::cli::ScanArgs;
#[cfg(feature = "browser")]
use crate::progress::{note, Progress};
#[cfg(feature = "browser")]
use std::time::Duration;
use tokio_util::sync::CancellationToken;
#[cfg(feature = "browser")]
pub(super) use webrev_browser::InteractionPolicy;
#[cfg(feature = "browser")]
use webrev_browser::{run_dynamic_with_report, BrowserPool, BrowserProfile};
#[cfg(feature = "browser")]
use webrev_core::{Endpoint, FindingKind, Method};
#[cfg(feature = "browser")]
use webrev_storage::InMemoryStorage;
use webrev_storage::Storage;

/// Without the `browser` feature (RUST-13) the policy type is a
/// local mirror so callers compile unchanged; every entry point
/// then fails clearly instead of driving Chromium.
#[cfg(not(feature = "browser"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum InteractionPolicy {
    ObserveOnly,
    Explore,
}

#[cfg(not(feature = "browser"))]
impl InteractionPolicy {
    pub(super) fn default_for(authenticated: bool, explore: bool) -> Self {
        if authenticated && !explore {
            Self::ObserveOnly
        } else {
            Self::Explore
        }
    }
}

#[cfg(not(feature = "browser"))]
pub async fn run(_args: ScanArgs) -> anyhow::Result<()> {
    Err(super::usage(
        "dynamic analysis is not compiled into this build",
        Some("rebuild with default features (or --features browser) to use `webrev dynamic`"),
    ))
}

#[cfg(not(feature = "browser"))]
pub(super) async fn run_pass_with_policy(
    _opsec: &webrev_core::OpsecConfig,
    _mission: &webrev_core::Mission,
    _duration_secs: u64,
    _policy: InteractionPolicy,
    _dom_invader: Option<bool>,
    _cancel: &CancellationToken,
    _storage: &dyn Storage,
) -> webrev_core::Result<usize> {
    Err(webrev_core::WebrevError::Config(
        "dynamic analysis is not compiled into this build (rebuild with --features browser)".into(),
    ))
}

#[cfg(feature = "browser")]
pub async fn run(args: ScanArgs) -> anyhow::Result<()> {
    super::reject_header_mining_flags(&args, "dynamic scan has no active pass")?;
    let (mission, opsec) = build_mission(&args)?;
    let storage = InMemoryStorage::new();
    storage.create_session(&mission)?;
    note!("mission '{}' — dynamic scan", mission.name);
    let cancel = CancellationToken::new();
    cancel_on_ctrl_c(&cancel);
    let policy = interaction_policy(args.observation_only, args.explore, !opsec.auth.is_empty());
    if policy == InteractionPolicy::ObserveOnly && !args.observation_only {
        note!(
            "authenticated session: observation-only by default (pass --explore to drive clicks)"
        );
    }
    let pass = run_pass_with_policy(
        &opsec,
        &mission,
        args.duration_secs,
        policy,
        dom_invader_choice(args.dom_invader, args.no_dom_invader),
        &cancel,
        &storage,
    )
    .await;
    let incomplete = match pass {
        Ok(0) => Some("dynamic pass visited no in-scope seed".to_owned()),
        Ok(total) => {
            note!("dynamic findings stored: {total}");
            None
        }
        Err(e) => Some(format!("dynamic pass failed: {e}")),
    };
    let interrupted = cancel.is_cancelled();
    let report = write_session_report(&mission, &storage, &args, interrupted)?;
    scan_outcome(&report, args.fail_on, incomplete, interrupted)
}

/// Resolve the browser interaction policy from CLI flags: explicit
/// `--observation-only` wins; otherwise authenticated sessions default to
/// observation-only and need `--explore` to drive clicks, while
/// unauthenticated sessions explore by default.
pub(super) fn interaction_policy(
    observation_only: bool,
    explore: bool,
    authenticated: bool,
) -> InteractionPolicy {
    if observation_only {
        InteractionPolicy::ObserveOnly
    } else {
        InteractionPolicy::default_for(authenticated, explore)
    }
}

/// DOM Invader choice from flags: explicit on/off, else the
/// policy-derived default (on in Explore, off in ObserveOnly).
pub(super) fn dom_invader_choice(opt_in: bool, opt_out: bool) -> Option<bool> {
    if opt_in {
        Some(true)
    } else if opt_out {
        Some(false)
    } else {
        None
    }
}

#[cfg(feature = "browser")]
pub(super) async fn run_pass_with_policy(
    opsec: &webrev_core::OpsecConfig,
    mission: &webrev_core::Mission,
    duration_secs: u64,
    policy: InteractionPolicy,
    dom_invader: Option<bool>,
    cancel: &CancellationToken,
    storage: &dyn Storage,
) -> webrev_core::Result<usize> {
    let mut profile = BrowserProfile::from_opsec(opsec)?
        .with_scope(mission.scope.clone())
        .with_interaction_policy(policy);
    if let Some(enabled) = dom_invader {
        profile = profile.with_dom_invader(enabled);
    }
    let pool = BrowserPool::new(1);
    let progress = Progress::start("dynamic");
    let result: webrev_core::Result<usize> = async {
        let mut total = 0usize;
        for seed in &mission.seeds {
            if !mission.scope.allows(seed) {
                note!("skip out-of-scope: {}", webrev_core::redact_url(seed));
                continue;
            }
            progress.stage(&webrev_core::redact_url(seed));
            let report = run_dynamic_with_report(
                &pool,
                &profile,
                seed,
                Duration::from_secs(duration_secs),
                mission.id,
                cancel.clone(),
            )
            .await?;
            let coverage = report.coverage_finding(mission.id, seed, policy);
            storage.insert_finding(coverage)?;
            let findings = report.findings;
            total += findings.len() + 1; // + coverage finding
            for finding in findings {
                // Endpoint side-table first (borrows), then the
                // finding itself moves into storage (RUST-7).
                if finding.kind == FindingKind::Endpoint {
                    let method = finding
                        .value
                        .split_whitespace()
                        .next()
                        .map_or(Method::Unknown, Method::parse);
                    let url = finding.url.clone().unwrap_or_else(|| finding.value.clone());
                    storage.insert_endpoint(
                        mission.id,
                        Endpoint::new(url, method, finding.provenance.source),
                    )?;
                }
                storage.insert_finding(finding)?;
            }
        }
        Ok(total)
    }
    .await;
    progress.finish().await;
    // Close even when navigation or recording a finding fails.
    pool.shutdown().await;
    result
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    #[test]
    fn authenticated_dynamic_defaults_to_observe_only() {
        assert_eq!(
            interaction_policy(false, false, true),
            InteractionPolicy::ObserveOnly
        );
        assert_eq!(
            interaction_policy(false, true, true),
            InteractionPolicy::Explore
        );
        assert_eq!(
            interaction_policy(true, false, true),
            InteractionPolicy::ObserveOnly
        );
        assert_eq!(
            interaction_policy(false, false, false),
            InteractionPolicy::Explore
        );
    }
}
