//! Replay / bounded-mutation CLI for captured WebSocket frames. Mirrors
//! `bola.rs`'s report-or-live-capture shape; see
//! `webrev_pipeline::active::ws_replay` for the actual probe and its
//! guardrails (scope, destructive-content refusal, frame budget).

use super::bola::{authorize_report_scope, capture_account, read_auth, read_report};
use crate::cli::WsReplayArgs;
use tokio_util::sync::CancellationToken;
use webrev_core::{ActiveLimits, AuthConfig, EgressPolicy, OpsecConfig};
use webrev_pipeline::{run_ws_replay_scan, ws_frame_candidates, WsMutation};
use webrev_report::SessionReport;

// One sequential driver (authorize -> capture/read -> compare -> write);
// splitting it would scatter the scope-authorization order.
#[allow(clippy::too_many_lines)]
pub async fn run(args: WsReplayArgs) -> anyhow::Result<()> {
    anyhow::ensure!(
        args.mutate_find.is_none() || args.b_auth.is_some() || args.mutate_replace.is_some(),
        "--mutate-find without --b-auth replays the mutated frame but has nothing to compare it \
         against; pass --b-auth for a cross-account signal, or drop --mutate-find for a plain \
         reproducibility replay"
    );
    let cancel = CancellationToken::new();
    super::cancel_on_ctrl_c(&cancel);
    let auth_a = read_auth(&args.auth)?;
    let auth_b = args.b_auth.as_deref().map(read_auth).transpose()?;
    anyhow::ensure!(
        distinct_accounts(&auth_a, auth_b.as_ref()),
        "--b-auth must be a distinct account profile from --auth, or every cross-account \
         comparison is vacuous"
    );
    let opsec = OpsecConfig {
        auth: auth_a.clone(),
        active: ActiveLimits {
            max_requests: args.max_requests,
            ..ActiveLimits::default()
        },
        // ws_replay refuses outright when a proxy is configured (see its
        // module docs): the egress policy here stays direct-only.
        egress: EgressPolicy::default(),
        ..OpsecConfig::default()
    };
    let mut opsec = opsec;
    if !args.seeds.is_empty() {
        opsec.auth_origins = webrev_core::auth_origins_from_seeds(&args.seeds);
    }
    let report = match (&args.report, args.seeds.is_empty()) {
        (Some(path), true) => read_report(path)?,
        (None, false) => {
            capture_account(
                &args.seeds,
                &args.scope,
                &opsec,
                args.duration_secs,
                args.explore,
                &cancel,
            )
            .await?
        }
        _ => anyhow::bail!("provide --seed (repeatable, optionally with --scope) or --report"),
    };
    // Same rule as BOLA: a report does not define its own authorization.
    let effective_scope = if args.seeds.is_empty() {
        authorize_report_scope(
            &[&report.mission.scope],
            &args.scope,
            args.trust_report_scope,
        )?
    } else {
        report.mission.scope.clone()
    };
    let candidates: Vec<_> = ws_frame_candidates(&report.findings)
        .into_iter()
        .filter(|c| {
            effective_scope.allows(&c.socket_url) && report.mission.scope.allows(&c.socket_url)
        })
        .collect();
    eprintln!(
        "ws-replay: {} captured `Sent` frame(s) eligible for replay",
        candidates
            .iter()
            .filter(|c| c.direction == webrev_pipeline::WsDirection::Sent)
            .count()
    );
    let mutation = match (&args.mutate_find, &args.mutate_replace) {
        (Some(find), Some(replace)) => Some(WsMutation {
            find: find.clone(),
            replace: replace.clone(),
        }),
        _ => None,
    };

    let findings = run_ws_replay_scan(
        &opsec,
        &effective_scope,
        report.mission.id,
        &auth_a,
        auth_b.as_ref(),
        &candidates,
        mutation.as_ref(),
        cancel.clone(),
    )
    .await?;
    let incomplete = super::no_requests_reason(&findings, "ws-replay");
    let signals = findings
        .iter()
        .filter(|f| f.kind == webrev_core::FindingKind::Idor)
        .count();
    let replayed = findings
        .iter()
        .filter(|f| f.kind == webrev_core::FindingKind::WebSocketReplay)
        .count();
    let result = SessionReport::build(report.mission.clone(), findings, Vec::new());
    let rendered = result.export_json(args.redact)?;
    if args.output == std::path::Path::new("-") {
        super::report::write_stdout(&rendered)?;
    } else {
        super::report::write_file(&args.output, &rendered)?;
        eprintln!(
            "ws-replay: {replayed} frame(s) replayed, {signals} cross-account signal(s); report \
             written to {}",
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

/// Not used directly (kept for parity with `bola::validate_account`'s intent,
/// inlined here since ws_replay accepts a lone account too): both account
/// configs, when both are given, must actually differ, or a cross-account
/// comparison is vacuous.
#[allow(dead_code)]
fn distinct_accounts(a: &AuthConfig, b: Option<&AuthConfig>) -> bool {
    b.is_none_or(|b| a != b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use webrev_core::{Mission, Scope};

    #[tokio::test]
    async fn report_mode_writes_coverage_without_network_when_no_frames_exist() {
        let directory = tempfile::tempdir().unwrap();
        let mission = Mission::new(
            "test",
            Scope::new(vec!["example.test".into()], vec![]),
            vec!["https://example.test/".into()],
        );
        let input = SessionReport::build(mission, Vec::new(), Vec::new())
            .to_json()
            .unwrap();
        let report_path = directory.path().join("report.json");
        std::fs::write(&report_path, &input).unwrap();
        let auth_path = directory.path().join("auth.json");
        std::fs::write(&auth_path, r#"{"bearer":"account-a"}"#).unwrap();
        let output = directory.path().join("result.json");
        let error = Box::pin(run(WsReplayArgs {
            report: Some(report_path),
            seeds: Vec::new(),
            scope: vec!["example.test".into()],
            trust_report_scope: false,
            auth: auth_path,
            b_auth: None,
            mutate_find: None,
            mutate_replace: None,
            output: output.clone(),
            max_requests: 10,
            duration_secs: 0,
            redact: false,
            explore: false,
        }))
        .await
        .unwrap_err();
        // No frame was replayed: coverage report is written, but the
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
    fn distinct_accounts_requires_an_actual_difference() {
        let a = AuthConfig {
            bearer: Some("x".into()),
            ..AuthConfig::default()
        };
        assert!(distinct_accounts(&a, None));
        assert!(!distinct_accounts(&a, Some(&a)));
    }
}
