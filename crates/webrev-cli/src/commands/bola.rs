//! Read-only BOLA checks from two account-specific dynamic scan reports.

use crate::cli::BolaArgs;
use anyhow::Context;
use tokio_util::sync::CancellationToken;
use webrev_core::{ActiveLimits, AuthConfig, EgressPolicy, Mission, OpsecConfig, Scope};
use webrev_pipeline::{active_targets, bola_candidates, run_bola_scan, BolaCandidate};
use webrev_report::SessionReport;
use webrev_storage::{InMemoryStorage, Storage};

// One sequential driver (authorize -> capture/read -> compare -> write);
// splitting it would scatter the scope-authorization order.
#[allow(clippy::too_many_lines)]
pub async fn run(args: BolaArgs) -> anyhow::Result<()> {
    anyhow::ensure!(
        args.max_requests >= 4,
        "--max-requests must allow at least four control requests"
    );
    let cancel = CancellationToken::new();
    super::cancel_on_ctrl_c(&cancel);
    let auth_a = read_auth(&args.a_auth)?;
    let auth_b = read_auth(&args.b_auth)?;
    let mut opsec = OpsecConfig {
        auth: auth_a.clone(),
        active: ActiveLimits {
            max_requests: args.max_requests,
            ..ActiveLimits::default()
        },
        egress: EgressPolicy {
            proxy: args.proxy.clone(),
            ..EgressPolicy::default()
        },
        ..OpsecConfig::default()
    };
    if !args.seeds.is_empty() {
        opsec.auth_origins = webrev_core::auth_origins_from_seeds(&args.seeds);
    }
    let (a, b) = match (&args.a_report, &args.b_report, args.seeds.is_empty()) {
        (Some(a_path), Some(b_path), true) => (read_report(a_path)?, read_report(b_path)?),
        (None, None, false) => {
            let a = capture_account(
                &args.seeds,
                &args.scope,
                &opsec,
                args.duration_secs,
                args.explore,
                &cancel,
            )
            .await?;
            opsec.auth = auth_b.clone();
            let b = capture_account(
                &args.seeds,
                &args.scope,
                &opsec,
                args.duration_secs,
                args.explore,
                &cancel,
            )
            .await?;
            opsec.auth = auth_a.clone();
            (a, b)
        }
        _ => anyhow::bail!("provide --seed (repeatable, optionally with --scope) or both --a-report and --b-report"),
    };
    // A report must not define its own authorization boundary: the
    // effective scope is the intersection of the reports' scopes with the
    // scope the operator explicitly passed, unless they explicitly trust
    // the reports' scope. Seed mode is already operator-authorized.
    let effective_scope = if args.seeds.is_empty() {
        authorize_report_scope(
            &[&a.mission.scope, &b.mission.scope],
            &args.scope,
            args.trust_report_scope,
        )?
    } else {
        a.mission.scope.clone()
    };
    let targets_a = active_targets(&a.mission, &a.findings);
    let targets_b = active_targets(&b.mission, &b.findings);
    let candidates: Vec<_> = bola_candidates(&targets_a, &targets_b)
        .into_iter()
        .filter(|candidate| {
            [&effective_scope, &a.mission.scope, &b.mission.scope]
                .iter()
                .all(|scope| {
                    scope.allows(&candidate.account_a_url) && scope.allows(&candidate.account_b_url)
                })
        })
        .collect();
    let (candidates, skipped) = without_masked_urls(candidates);
    if skipped > 0 {
        eprintln!(
            "BOLA: skipped {skipped} pair(s) whose captured URL had a credential masked; \
             capture them again without --redact (or WEBREV_REPORT_REDACT) to compare them"
        );
    }
    eprintln!(
        "BOLA: {} captured object pair(s) eligible for read-only comparison",
        candidates.len()
    );

    let findings = run_bola_scan(
        &opsec,
        &effective_scope,
        a.mission.id,
        &auth_a,
        &auth_b,
        &candidates,
        cancel.clone(),
    )
    .await?;
    let incomplete = super::no_requests_reason(&findings, "BOLA");
    let signals = findings
        .iter()
        .filter(|f| f.kind == webrev_core::FindingKind::Idor)
        .count();
    let report = SessionReport::build(a.mission.clone(), findings, Vec::new());
    let rendered = report.export_json(args.redact)?;
    if args.output == std::path::Path::new("-") {
        super::report::write_stdout(&rendered)?;
    } else {
        super::report::write_file(&args.output, &rendered)?;
        eprintln!(
            "BOLA: {signals} signal(s); report written to {}",
            args.output.display()
        );
        super::warn_if_raw(args.redact);
    }
    if cancel.is_cancelled() {
        return Err(super::Interrupted.into());
    }
    if let Some(message) = incomplete {
        return Err(super::IncompleteScan { message }.into());
    }
    Ok(())
}

pub(crate) async fn capture_account(
    seeds: &[String],
    scope: &[String],
    opsec: &OpsecConfig,
    duration_secs: u64,
    explore: bool,
    cancel: &CancellationToken,
) -> anyhow::Result<SessionReport> {
    let mut hosts = Vec::new();
    for seed in seeds {
        let url = reqwest::Url::parse(seed).with_context(|| {
            format!("invalid BOLA seed URL {:?}", webrev_core::redact_url(seed))
        })?;
        anyhow::ensure!(
            matches!(url.scheme(), "http" | "https"),
            "BOLA seeds must use HTTP(S)"
        );
        anyhow::ensure!(
            url.username().is_empty() && url.password().is_none(),
            "BOLA seeds must not contain URL credentials"
        );
        hosts.push(webrev_core::Scope::canonical_host(&url).context("BOLA seed missing host")?);
    }
    hosts.sort();
    hosts.dedup();
    let include = if scope.is_empty() {
        hosts
    } else {
        super::normalize_scope_hosts(scope)?
    };
    let boundary = Scope::new(include, Vec::new());
    anyhow::ensure!(
        seeds.iter().all(|seed| boundary.allows(seed)),
        "every BOLA seed must be inside --scope"
    );
    let mission = Mission::new("bola-capture", boundary, seeds.to_vec());
    let storage = InMemoryStorage::new();
    storage.create_session(&mission)?;
    // Capture is authenticated: observation-only unless --explore.
    let policy =
        super::dynamic_scan::InteractionPolicy::default_for(!opsec.auth.is_empty(), explore);
    super::dynamic_scan::run_pass_with_policy(
        opsec,
        &mission,
        duration_secs,
        policy,
        None,
        cancel,
        &storage,
    )
    .await?;
    Ok(SessionReport::build(
        mission.clone(),
        storage.findings_by_session(mission.id)?,
        storage.endpoints_by_session(mission.id)?,
    ))
}

/// Object ids survive masking, but a credential in a captured URL does not: a
/// pair whose URL now says `[REDACTED]` cannot be replayed as it was seen.
/// Returns the replayable pairs and how many were dropped.
fn without_masked_urls(candidates: Vec<BolaCandidate>) -> (Vec<BolaCandidate>, usize) {
    let total = candidates.len();
    let replayable: Vec<_> = candidates
        .into_iter()
        .filter(|candidate| {
            !(candidate.account_a_url.contains("REDACTED")
                || candidate.account_b_url.contains("REDACTED"))
        })
        .collect();
    let skipped = total - replayable.len();
    (replayable, skipped)
}

pub(crate) fn read_report(path: &std::path::Path) -> anyhow::Result<SessionReport> {
    let bytes =
        std::fs::read(path).with_context(|| format!("reading report {}", path.display()))?;
    let report = SessionReport::from_json(&bytes)
        .with_context(|| format!("parsing report {}", path.display()))?;
    Ok(report)
}

pub(crate) fn read_auth(path: &std::path::Path) -> anyhow::Result<AuthConfig> {
    let bytes =
        std::fs::read(path).with_context(|| format!("reading auth file {}", path.display()))?;
    let auth: AuthConfig = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing auth file {}", path.display()))?;
    auth.validate()
        .with_context(|| format!("invalid auth file {}", path.display()))?;
    Ok(auth)
}

/// The scope a report-driven run may touch. With an explicit CLI `--scope`,
/// that scope (plus every report exclusion) is the boundary and candidates
/// are additionally filtered by each report's own scope, i.e. the
/// intersection. Without it, the run is refused unless the operator passes
/// `--trust-report-scope`: a forged report must not be able to aim account
/// credentials at a third party by declaring that party in scope.
pub(crate) fn authorize_report_scope(
    report_scopes: &[&Scope],
    cli_scope: &[String],
    trust_report_scope: bool,
) -> anyhow::Result<Scope> {
    let mut exclude: Vec<String> = report_scopes
        .iter()
        .flat_map(|scope| scope.exclude.iter().cloned())
        .collect();
    exclude.sort();
    exclude.dedup();
    if !cli_scope.is_empty() {
        return Ok(Scope::new(
            super::normalize_scope_hosts(cli_scope)?,
            exclude,
        ));
    }
    if trust_report_scope {
        let include = report_scopes
            .first()
            .map_or_else(Vec::new, |scope| scope.include.clone());
        return Ok(Scope::new(include, exclude));
    }
    anyhow::bail!(
        "refusing to trust the scope recorded in the input report(s): a forged report could          direct account credentials at a third party. Pass --scope <host> (repeatable) to          authorize the target explicitly, or --trust-report-scope if you produced these          reports yourself"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn report_mode_writes_coverage_without_network_when_no_pairs_exist() {
        let directory = tempfile::tempdir().unwrap();
        let mission = Mission::new(
            "test",
            Scope::new(vec!["example.test".into()], vec![]),
            vec!["https://example.test/".into()],
        );
        let input = SessionReport::build(mission, Vec::new(), Vec::new())
            .to_json()
            .unwrap();
        let a_report = directory.path().join("a-report.json");
        let b_report = directory.path().join("b-report.json");
        std::fs::write(&a_report, &input).unwrap();
        std::fs::write(&b_report, &input).unwrap();
        let a_auth = directory.path().join("a-auth.json");
        let b_auth = directory.path().join("b-auth.json");
        std::fs::write(&a_auth, r#"{"bearer":"account-a"}"#).unwrap();
        std::fs::write(&b_auth, r#"{"bearer":"account-b"}"#).unwrap();
        let output = directory.path().join("result.json");
        let error = run(BolaArgs {
            a_report: Some(a_report),
            b_report: Some(b_report),
            seeds: Vec::new(),
            scope: vec!["example.test".into()],
            trust_report_scope: false,
            a_auth,
            b_auth,
            output: output.clone(),
            max_requests: 4,
            proxy: None,
            duration_secs: 0,
            redact: false,
            explore: false,
        })
        .await
        .unwrap_err();
        // No pair was probed: coverage report is written, but the
        // outcome is incomplete (exit 4), not a clean "nothing found".
        assert!(error
            .downcast_ref::<crate::commands::IncompleteScan>()
            .is_some());
        let result: SessionReport =
            serde_json::from_slice(&std::fs::read(output).unwrap()).unwrap();
        assert_eq!(result.findings.len(), 1);
        assert!(result.findings[0].coverage.is_some());
    }

    #[test]
    fn masked_reports_are_read_and_keep_their_marker() {
        let directory = tempfile::tempdir().unwrap();
        let mission = Mission::new(
            "test",
            Scope::new(vec!["example.test".into()], vec![]),
            vec!["https://example.test/".into()],
        );
        let report = SessionReport::build(mission, Vec::new(), Vec::new());
        let masked = directory.path().join("masked.json");
        std::fs::write(&masked, report.export_json(true).unwrap()).unwrap();
        let raw = directory.path().join("raw.json");
        std::fs::write(&raw, report.export_json(false).unwrap()).unwrap();

        assert!(read_report(&masked).unwrap().redacted);
        assert!(!read_report(&raw).unwrap().redacted);
    }

    #[test]
    fn pairs_with_a_masked_credential_are_skipped_but_object_ids_are_kept() {
        let id = "550e8400-e29b-41d4-a716-446655440001";
        let pair = |a: String, b: String| BolaCandidate {
            route: "/api/orders/{uuid}".into(),
            account_a_url: a,
            account_b_url: b,
        };
        let (kept, skipped) = without_masked_urls(vec![
            pair(
                format!("https://x.test/api/orders/{id}"),
                "https://x.test/api/orders/550e8400-e29b-41d4-a716-446655440002".into(),
            ),
            pair(
                format!("https://x.test/api/orders/{id}?token=[REDACTED]"),
                "https://x.test/api/orders/550e8400-e29b-41d4-a716-446655440002".into(),
            ),
        ]);
        assert_eq!((kept.len(), skipped), (1, 1));
        assert!(kept[0].account_a_url.ends_with(id));
    }
    #[test]
    fn forged_report_scope_is_intersected_with_explicit_cli_scope() {
        let forged = Scope::new(vec!["evil.example".into()], vec![]);
        let effective =
            authorize_report_scope(&[&forged], &["example.test".into()], false).unwrap();
        // The forged host is not authorized; the explicit one is (candidates
        // must additionally pass the report scope, so only the intersection
        // is ever touched).
        assert!(!effective.allows("https://evil.example/api/orders/1"));
        assert!(effective.allows("https://api.example.test/api/orders/1"));
        assert!(!forged.allows("https://api.example.test/api/orders/1"));
    }

    #[test]
    fn report_scope_without_explicit_authorization_is_refused() {
        let report = Scope::new(vec!["example.test".into()], vec![]);
        let err = authorize_report_scope(&[&report], &[], false).unwrap_err();
        let message = err.to_string();
        assert!(message.contains("--scope"), "{message}");
        assert!(message.contains("--trust-report-scope"), "{message}");
        // Explicit trust is the documented migration for own reports.
        let trusted = authorize_report_scope(&[&report], &[], true).unwrap();
        assert!(trusted.allows("https://api.example.test/"));
        assert!(!trusted.allows("https://evil.example/"));
    }
}
