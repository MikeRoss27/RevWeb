// crates/webrev-cli/src/commands/scan.rs
//! `webrev scan`: the one-shot convenience command. Runs the static pipeline,
//! optionally a dynamic pass, then writes a report — all against a single
//! session — so a newcomer gets findings from one command.

use super::{build_mission, extractor_registry, note_extractor_timings};
use crate::cli::{Format, ScanAllArgs};
use crate::progress::{note, Progress};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use webrev_core::{Confidence, Severity};
use webrev_pipeline::StageContext;
use webrev_report::{RenderOptions, ScopeFilter, SessionReport};
use webrev_storage::{InMemoryStorage, Storage};

pub async fn run(args: ScanAllArgs) -> anyhow::Result<()> {
    if !args.active {
        super::reject_header_mining_flags(&args.scan, "scan without --active")?;
    }
    let fail_on = args.scan.fail_on;
    let (report, incomplete, interrupted) = run_scan(args).await?;
    super::scan_outcome(&report, fail_on, incomplete, interrupted)
}

// The one-shot flow reads best as a single top-to-bottom sequence.
#[allow(clippy::too_many_lines)]
async fn run_scan(args: ScanAllArgs) -> anyhow::Result<(SessionReport, Option<String>, bool)> {
    let ScanAllArgs {
        scan,
        dynamic,
        active,
        format,
        no_report,
    } = args;

    let (mission, opsec) = build_mission(&scan)?;
    let storage: Arc<dyn Storage> = Arc::new(InMemoryStorage::new());
    storage.create_session(&mission)?;
    let mission = Arc::new(mission);
    let opsec = Arc::new(opsec);
    let cancel = CancellationToken::new();
    super::cancel_on_ctrl_c(&cancel);
    let mut incomplete: Vec<String> = Vec::new();
    note!(
        "mission '{}' — scan (static{}{})",
        mission.name,
        if dynamic { " + dynamic" } else { "" },
        if active { " + active" } else { "" }
    );

    // --- static pipeline (fetch → extract → store) ------------------------
    let registry = extractor_registry();
    let ctx = StageContext::new(
        Arc::clone(&mission),
        Arc::clone(&opsec),
        Arc::clone(&registry),
        Arc::clone(&storage),
        cancel.clone(),
    );
    let builder = webrev_pipeline::stages::static_pipeline();
    let mut progress = Progress::start("static");
    progress.watch(builder.subscribe());
    let summary = builder.run(ctx, Vec::new()).await;
    progress.finish().await;
    match summary {
        Ok(summary) => {
            note!(
                "static:  {} findings stored, {} stage errors",
                summary.findings_emitted,
                summary.errors
            );
            if summary.errors > 0 {
                incomplete.push(format!(
                    "static: {} stage error(s): {}",
                    summary.errors,
                    summary.error_messages.join("; ")
                ));
            }
        }
        Err(e) => incomplete.push(format!("static pipeline failed: {e}")),
    }
    note_extractor_timings(&registry);

    // --- optional dynamic pass (same session) -----------------------------
    if dynamic && !cancel.is_cancelled() {
        let policy = super::dynamic_scan::interaction_policy(
            scan.observation_only,
            scan.explore,
            !opsec.auth.is_empty(),
        );
        match super::dynamic_scan::run_pass_with_policy(
            opsec.as_ref(),
            &mission,
            scan.duration_secs,
            policy,
            super::dynamic_scan::dom_invader_choice(scan.dom_invader, scan.no_dom_invader),
            &cancel,
            storage.as_ref(),
        )
        .await
        {
            Ok(0) => incomplete.push("dynamic pass visited no in-scope seed".to_owned()),
            Ok(dyn_total) => note!("dynamic: {dyn_total} findings stored"),
            Err(e) => incomplete.push(format!("dynamic pass failed: {e}")),
        }
    }

    // --- optional active pass (same session, over discovered endpoints) --
    if active && !cancel.is_cancelled() {
        note!("active scanning sends abnormal traffic: authorized targets only.");
        let captured = storage.findings_by_session(mission.id)?;
        let endpoints = webrev_pipeline::active_targets(&mission, &captured);
        let mining = super::active_scan::mining_input(&scan, &captured)?;
        match super::active_scan::run_pass(&opsec, &mission, &endpoints, &mining, cancel.clone())
            .await
        {
            Ok(findings) => {
                if let Some(reason) = super::no_requests_reason(&findings, "active") {
                    incomplete.push(reason);
                }
                let stored = findings.len();
                for finding in findings {
                    storage.insert_finding(finding)?;
                }
                note!("active:  {} findings stored", stored);
            }
            Err(e) => incomplete.push(format!("active pass failed: {e}")),
        }
    }

    // --- end-of-scan report -----------------------------------------------
    let findings = storage.findings_by_session(mission.id)?;
    let endpoints = storage.endpoints_by_session(mission.id)?;
    let report = SessionReport::build((*mission).clone(), findings, endpoints);
    let opts = super::output::ShowOpts::from_args(&scan, cancel.is_cancelled());
    if no_report {
        super::output::show(&report, opts)?;
        note!("done. in-memory session discarded; no report written.");
        return Ok((
            report,
            (!incomplete.is_empty()).then(|| incomplete.join("; ")),
            cancel.is_cancelled(),
        ));
    }
    if scan.report != std::path::Path::new("-") {
        super::output::show(&report, opts)?;
    }

    let options = RenderOptions {
        format: format.into(),
        scope: ScopeFilter::All,
        min_confidence: Confidence::Low,
        min_severity: Severity::Info,
        redact: scan.redact,
    };
    let rendered = report.render(options)?;
    if scan.report == std::path::Path::new("-") {
        super::report::write_stdout(&rendered)?;
        return Ok((
            report,
            (!incomplete.is_empty()).then(|| incomplete.join("; ")),
            cancel.is_cancelled(),
        ));
    }
    super::report::write_file(&scan.report, &rendered)?;
    note!("report written to {}", scan.report.display());
    super::warn_if_raw(scan.redact);
    if format == Format::Json {
        note!(
            "done. convert this report with: webrev report --input \"{}\" --format <FORMAT>",
            scan.report.display()
        );
    } else {
        note!("done. in-memory session discarded.");
    }
    Ok((
        report,
        (!incomplete.is_empty()).then(|| incomplete.join("; ")),
        cancel.is_cancelled(),
    ))
}
