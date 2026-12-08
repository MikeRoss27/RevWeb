//! Document associations reported by Chromium's CDP sessions.

use super::{browser_request_allowed, capture::AbortOnDrop};
use chromiumoxide::cdp::browser_protocol::network::{EventRequestWillBeSent, ResourceType};
use chromiumoxide::cdp::browser_protocol::page::{
    EventFrameDetached, EventFrameNavigated, EventNavigatedWithinDocument,
};
use chromiumoxide::cdp::js_protocol::{
    debugger::{EnableParams, EventScriptParsed, SetSkipAllPausesParams},
    runtime::ScriptId,
};
use chromiumoxide::Page;
use futures::StreamExt;
use std::collections::{hash_map::Entry, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use webrev_core::{Finding, Provenance, Scope, Source};

const MAX_CDP_PROVENANCE_ENTRIES: usize = 4096;

pub(super) fn request_document(event: &EventRequestWillBeSent) -> Option<&str> {
    // Document requests, including navigations, report the document being
    // loaded. They cannot establish the URL of the initiator.
    let is_subresource = event
        .r#type
        .as_ref()
        .is_some_and(|kind| *kind != ResourceType::Document);
    (is_subresource && event.frame_id.is_some() && !event.loader_id.as_ref().is_empty())
        .then_some(event.document_url.as_str())
}

pub(super) fn record_page(finding: &mut Finding, document: Option<&str>, scope: &Scope) {
    let Some(document) = document.filter(|url| {
        (url.starts_with("http://") || url.starts_with("https://"))
            && browser_request_allowed(scope, url)
    }) else {
        return;
    };
    finding.add_provenance(Provenance::new(Source::Browser, Some(document.to_owned())));
}

pub(super) struct SocketProvenance {
    documents: Arc<Mutex<SocketDocuments>>,
    tasks: [AbortOnDrop; 4],
}

impl SocketProvenance {
    pub(super) async fn start(page: &Page, cancel: &CancellationToken) -> Option<Self> {
        // This is optional telemetry. Set skip-pauses before enabling Debugger
        // and use the fresh capture tab, which closes before the pool reuses
        // its browser. Failure or delay must not block normal network capture.
        tokio::select! {
            () = cancel.cancelled() => None,
            result = tokio::time::timeout(Duration::from_secs(1), Self::try_start(page)) => {
                result.ok().flatten()
            }
        }
    }

    async fn try_start(page: &Page) -> Option<Self> {
        let mut scripts = page.event_listener::<EventScriptParsed>().await.ok()?;
        let mut frames = page.event_listener::<EventFrameNavigated>().await.ok()?;
        let mut same_doc = page
            .event_listener::<EventNavigatedWithinDocument>()
            .await
            .ok()?;
        let mut detached = page.event_listener::<EventFrameDetached>().await.ok()?;
        page.execute(SetSkipAllPausesParams::new(true)).await.ok()?;
        page.execute(EnableParams {
            max_scripts_cache_size: Some(0.0),
        })
        .await
        .ok()?;

        let documents = Arc::new(Mutex::new(SocketDocuments::default()));
        let index = Arc::clone(&documents);
        let scripts = AbortOnDrop(tokio::spawn(async move {
            while let Some(event) = scripts.next().await {
                let Ok(mut index) = index.lock() else { break };
                let frame = event.execution_context_aux_data.as_ref().and_then(|aux| {
                    (aux.get("isDefault")?.as_bool()?)
                        .then(|| aux.get("frameId")?.as_str())
                        .flatten()
                });
                index.record_script(event.script_id.clone(), frame);
            }
        }));
        let index = Arc::clone(&documents);
        let frames = AbortOnDrop(tokio::spawn(async move {
            while let Some(event) = frames.next().await {
                let Ok(mut index) = index.lock() else { break };
                let frame = &event.frame;
                let url = frame.url.clone() + frame.url_fragment.as_deref().unwrap_or_default();
                index.record_frame(frame.id.as_ref(), Some(&url));
            }
        }));
        let index = Arc::clone(&documents);
        let same_doc = AbortOnDrop(tokio::spawn(async move {
            while let Some(event) = same_doc.next().await {
                let Ok(mut index) = index.lock() else { break };
                // The socket event lacks a timestamp tying it to a particular
                // history entry, so leave a frame with changed URL ambiguous.
                index.record_frame(event.frame_id.as_ref(), None);
            }
        }));
        let index = Arc::clone(&documents);
        let detached = AbortOnDrop(tokio::spawn(async move {
            while let Some(event) = detached.next().await {
                let Ok(mut index) = index.lock() else { break };
                index.record_frame(event.frame_id.as_ref(), None);
            }
        }));
        Some(Self {
            documents,
            tasks: [scripts, frames, same_doc, detached],
        })
    }

    pub(super) fn finish(self) -> SocketDocuments {
        for task in &self.tasks {
            task.abort();
        }
        self.documents
            .lock()
            .map(|mut captured| std::mem::take(&mut *captured))
            .unwrap_or_default()
    }
}

#[derive(Default)]
pub(super) struct SocketDocuments {
    scripts: HashMap<ScriptId, Option<String>>,
    frames: HashMap<String, Option<String>>,
    overflow: bool,
}

impl SocketDocuments {
    fn record_script(&mut self, script: ScriptId, frame: Option<&str>) {
        self.overflow |= !record_unique(&mut self.scripts, script, frame);
    }

    fn record_frame(&mut self, frame: &str, document: Option<&str>) {
        self.overflow |= !record_unique(&mut self.frames, frame.to_owned(), document);
    }

    pub(super) fn document(&self, script: &ScriptId) -> Option<&str> {
        if self.overflow {
            return None;
        }
        let frame = self.scripts.get(script)?.as_deref()?;
        self.frames.get(frame)?.as_deref()
    }
}

/// Keep a unique association, with conflicting or missing evidence recorded
/// as permanently unknown. Different CDP event streams can be polled in
/// different orders, so a later lookup must not depend on insertion order.
fn record_unique<K: Eq + std::hash::Hash>(
    index: &mut HashMap<K, Option<String>>,
    key: K,
    value: Option<&str>,
) -> bool {
    let has_room = index.len() < MAX_CDP_PROVENANCE_ENTRIES;
    match index.entry(key) {
        Entry::Vacant(slot) if has_room => {
            slot.insert(value.map(str::to_owned));
        }
        Entry::Vacant(_) => return false,
        Entry::Occupied(mut slot) => {
            if slot.get().as_deref() != value {
                slot.insert(None);
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_page_requires_a_unique_default_frame_and_document() {
        let script = ScriptId::new("source");
        let mut captured = SocketDocuments::default();
        captured.record_frame("main", Some("https://app.test/old"));
        captured.record_frame("child", Some("https://app.test/child"));
        assert_eq!(captured.document(&script), None);

        captured.record_script(script.clone(), Some("child"));
        assert_eq!(captured.document(&script), Some("https://app.test/child"));

        captured.record_frame("child", Some("https://app.test/next"));
        assert_eq!(captured.document(&script), None);

        let ambiguous = ScriptId::new("ambiguous");
        captured.record_script(ambiguous.clone(), Some("main"));
        captured.record_script(ambiguous.clone(), None);
        captured.record_script(ambiguous.clone(), Some("main"));
        assert_eq!(captured.document(&ambiguous), None);
    }
}
