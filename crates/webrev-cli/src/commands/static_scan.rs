// crates/webrev-cli/src/commands/static_scan.rs
//! `webrev static`: fetch + extract over the mission seeds.

use super::{
    build_mission, cancel_on_ctrl_c, extractor_registry, note_extractor_timings, scan_outcome,
    write_session_report,
};
use crate::cli::ScanArgs;
use crate::progress::{note, Progress};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use webrev_pipeline::StageContext;
use webrev_storage::{InMemoryStorage, Storage};

pub async fn run(args: ScanArgs) -> anyhow::Result<()> {
    super::reject_header_mining_flags(&args, "static scan has no active pass")?;
    let (mission, opsec) = build_mission(&args)?;
    let storage: Arc<dyn Storage> = Arc::new(InMemoryStorage::new());
    storage.create_session(&mission)?;
    note!("mission '{}' — static scan", mission.name);

    let cancel = CancellationToken::new();
    cancel_on_ctrl_c(&cancel);
    let registry = extractor_registry();
    let ctx = StageContext::new(
        Arc::new(mission.clone()),
        Arc::new(opsec),
        Arc::clone(&registry),
        Arc::clone(&storage),
        cancel.clone(),
    );

    let builder = webrev_pipeline::stages::static_pipeline();
    let mut progress = Progress::start("static");
    progress.watch(builder.subscribe());
    let summary = builder.run(ctx, Vec::new()).await;
    progress.finish().await;
    let incomplete = match summary {
        Ok(summary) => {
            note!("stages: {}", summary.stages.join(" -> "));
            note!("findings stored: {}", summary.findings_emitted);
            note!("stage errors:    {}", summary.errors);
            (summary.errors > 0).then(|| {
                format!(
                    "{} stage error(s): {}",
                    summary.errors,
                    summary.error_messages.join("; ")
                )
            })
        }
        Err(e) => Some(format!("static pipeline failed: {e}")),
    };
    note_extractor_timings(&registry);
    let interrupted = cancel.is_cancelled();
    let report = write_session_report(&mission, storage.as_ref(), &args, interrupted)?;
    scan_outcome(&report, args.fail_on, incomplete, interrupted)
}
