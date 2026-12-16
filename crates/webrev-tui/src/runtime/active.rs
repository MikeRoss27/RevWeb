//! Active probes share the live session and surface each result in the TUI.
use super::controller::Controller;
use crate::events::UiEvent;
use std::sync::Arc;
use webrev_pipeline::{run_active_scan, PipelineEvent};

impl Controller {
    pub(super) fn start_active(&self, ui_tx: crate::events::UiSender) {
        let this = self.clone();
        let mission = Arc::clone(&self.mission);
        let opsec = Arc::clone(&self.opsec);
        let storage = Arc::clone(&self.storage);
        let cancel = self.cancel.clone();
        tokio::spawn(async move {
            let result: anyhow::Result<usize> = async {
                let captured = storage.findings_by_session(mission.id)?;
                let endpoints = webrev_pipeline::active_targets(&mission, &captured);
                let findings =
                    run_active_scan(&opsec, &mission.scope, mission.id, &endpoints, cancel).await?;
                let count = findings.len();
                for finding in findings {
                    let event = finding.clone();
                    storage.insert_finding(finding)?;
                    let _ = ui_tx
                        .send_async(UiEvent::Pipeline(PipelineEvent::Finding(Box::new(event))))
                        .await;
                }
                Ok(count)
            }
            .await;
            let message = match result {
                Ok(count) => {
                    format!("active scan done: {count} findings (signals need verification)")
                }
                Err(e) => format!("active scan error: {e}"),
            };
            this.finish_scan(&ui_tx, message).await;
        });
    }
}
