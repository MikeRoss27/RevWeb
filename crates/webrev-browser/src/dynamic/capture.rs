//! Bounded CDP capture and conversion to findings.

use super::provenance::{record_page, request_document, SocketProvenance};
use super::{browser_err, browser_request_allowed};
use crate::har::HarEntry;
use crate::hooks::HookRecord;
use crate::policy::{request_refusal, InteractionPolicy};
use chromiumoxide::cdp::browser_protocol::network::{
    EventRequestWillBeSent, EventWebSocketCreated, EventWebSocketFrameReceived,
    EventWebSocketFrameSent, RequestId,
};
use chromiumoxide::cdp::js_protocol::runtime::ScriptId;
use chromiumoxide::Page;
use futures::StreamExt;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;
use webrev_core::{
    Confidence, Endpoint, Finding, FindingKind, Method, Provenance, Result, Scope, SessionId,
    Source,
};

const MAX_WS_FRAMES: usize = 50;
const MAX_WS_PAYLOAD_CHARS: usize = 500;
const MAX_HAR_ENTRIES: usize = 2000;
const MAX_WS_SCRIPT_ASSOCIATIONS: usize = 2000;

/// Capture tasks must stop even if setup, navigation or collection fails.
pub(super) struct AbortOnDrop(pub(super) tokio::task::JoinHandle<()>);

impl AbortOnDrop {
    pub(super) fn abort(&self) {
        self.0.abort();
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct RequestObservation {
    entry: HarEntry,
    document: Option<String>,
}

struct SocketObservation {
    url: String,
    script_id: Option<ScriptId>,
}

#[derive(Default)]
struct NetworkEvents {
    requests: Vec<RequestObservation>,
    sockets: HashMap<RequestId, SocketObservation>,
    frames: Vec<(RequestId, &'static str, String)>,
}

pub(super) struct NetworkCapture {
    events: Arc<Mutex<NetworkEvents>>,
    tasks: [AbortOnDrop; 4],
    provenance: Option<SocketProvenance>,
}

impl NetworkCapture {
    pub(super) async fn start(page: &Page, cancel: &CancellationToken) -> Result<Self> {
        let events = Arc::new(Mutex::new(NetworkEvents::default()));
        let mut requests = page
            .event_listener::<EventRequestWillBeSent>()
            .await
            .map_err(browser_err)?;
        let mut sockets = page
            .event_listener::<EventWebSocketCreated>()
            .await
            .map_err(browser_err)?;
        let mut sent = page
            .event_listener::<EventWebSocketFrameSent>()
            .await
            .map_err(browser_err)?;
        let mut received = page
            .event_listener::<EventWebSocketFrameReceived>()
            .await
            .map_err(browser_err)?;
        let provenance = SocketProvenance::start(page, cancel).await;

        let captured = Arc::clone(&events);
        let requests = AbortOnDrop(tokio::spawn(async move {
            while let Some(event) = requests.next().await {
                let Ok(mut captured) = captured.lock() else {
                    break;
                };
                if captured.requests.len() < MAX_HAR_ENTRIES {
                    let request = &event.request;
                    let headers = serde_json::to_value(&request.headers)
                        .ok()
                        .and_then(|value| serde_json::from_value(value).ok())
                        .unwrap_or_default();
                    captured.requests.push(RequestObservation {
                        entry: HarEntry {
                            method: request.method.clone(),
                            url: request.url.clone(),
                            headers,
                        },
                        document: request_document(&event).map(str::to_owned),
                    });
                }
            }
        }));
        let captured = Arc::clone(&events);
        let sockets = AbortOnDrop(tokio::spawn(async move {
            while let Some(event) = sockets.next().await {
                let Ok(mut captured) = captured.lock() else {
                    break;
                };
                let script_id = if captured.sockets.len() < MAX_WS_SCRIPT_ASSOCIATIONS {
                    event
                        .initiator
                        .as_ref()
                        .and_then(|initiator| initiator.stack.as_ref())
                        .and_then(|stack| stack.call_frames.first())
                        .map(|frame| frame.script_id.clone())
                } else {
                    None
                };
                captured.sockets.insert(
                    event.request_id.clone(),
                    SocketObservation {
                        url: event.url.clone(),
                        script_id,
                    },
                );
            }
        }));
        let captured = Arc::clone(&events);
        let sent = AbortOnDrop(tokio::spawn(async move {
            while let Some(event) = sent.next().await {
                collect_frame(
                    &captured,
                    &event.request_id,
                    "sent",
                    &event.response.payload_data,
                );
            }
        }));
        let captured = Arc::clone(&events);
        let received = AbortOnDrop(tokio::spawn(async move {
            while let Some(event) = received.next().await {
                collect_frame(
                    &captured,
                    &event.request_id,
                    "received",
                    &event.response.payload_data,
                );
            }
        }));

        Ok(Self {
            events,
            tasks: [requests, sockets, sent, received],
            provenance,
        })
    }

    pub(super) fn findings(
        self,
        hooks: &str,
        seed: &str,
        scope: &Scope,
        session: SessionId,
        policy: InteractionPolicy,
    ) -> Vec<Finding> {
        for task in &self.tasks {
            task.abort();
        }
        let events = self
            .events
            .lock()
            .map(|mut captured| std::mem::take(&mut *captured))
            .unwrap_or_default();
        let pages = self.provenance.map(SocketProvenance::finish);
        let mut endpoints = EndpointFindings::default();
        for record in serde_json::from_str::<Vec<HookRecord>>(hooks).unwrap_or_default() {
            if let Some((url, method)) = allowed_hook_url(seed, &record, scope, policy) {
                let primary = record.trigger.map(|trigger| format!("click: {trigger}"));
                endpoints.insert(session, &url, method, Confidence::High, primary);
            }
        }
        for request in &events.requests {
            let url = &request.entry.url;
            let method = Method::parse(&request.entry.method);
            if request_refusal(
                browser_request_allowed(scope, url),
                policy,
                &method.to_string(),
            )
            .is_some()
            {
                continue;
            }
            let finding = endpoints.insert(session, url, method, Confidence::Medium, None);
            record_page(finding, request.document.as_deref(), scope);
        }
        for socket in events.sockets.values() {
            if browser_request_allowed(scope, &socket.url) {
                let finding =
                    endpoints.insert(session, &socket.url, Method::Get, Confidence::High, None);
                let document = pages
                    .as_ref()
                    .and_then(|pages| pages.document(socket.script_id.as_ref()?));
                record_page(finding, document, scope);
            }
        }
        for (request_id, direction, payload) in events.frames {
            let socket = events.sockets.get(&request_id);
            let socket_url = socket.map_or("unknown", |socket| socket.url.as_str());
            let payload = if payload.chars().count() > MAX_WS_PAYLOAD_CHARS {
                payload
                    .chars()
                    .take(MAX_WS_PAYLOAD_CHARS)
                    .collect::<String>()
                    + "…"
            } else {
                payload
            };
            let mut finding = Finding::new(
                session,
                FindingKind::WebSocketFrame,
                None,
                payload,
                Confidence::Medium,
                Provenance::new(Source::Browser, Some(format!("{direction} {socket_url}"))),
            );
            let document = socket
                .filter(|socket| browser_request_allowed(scope, &socket.url))
                .and_then(|socket| pages.as_ref()?.document(socket.script_id.as_ref()?));
            record_page(&mut finding, document, scope);
            endpoints.findings.push(finding);
        }
        endpoints.findings
    }
}

fn collect_frame(
    events: &Mutex<NetworkEvents>,
    id: &RequestId,
    direction: &'static str,
    payload: &str,
) {
    if let Ok(mut events) = events.lock() {
        if events.frames.len() < MAX_WS_FRAMES {
            events
                .frames
                .push((id.clone(), direction, payload.to_owned()));
        }
    }
}

fn allowed_hook_url(
    seed: &str,
    record: &HookRecord,
    scope: &Scope,
    policy: InteractionPolicy,
) -> Option<(String, Method)> {
    let url = url::Url::parse(seed)
        .and_then(|base| base.join(&record.url))
        .map_or_else(|_| record.url.clone(), |resolved| resolved.to_string());
    request_refusal(browser_request_allowed(scope, &url), policy, &record.method)
        .is_none()
        .then(|| (url, Method::parse(&record.method)))
}

#[derive(Default)]
struct EndpointFindings {
    indices: HashMap<(String, Method), usize>,
    findings: Vec<Finding>,
}

impl EndpointFindings {
    fn insert(
        &mut self,
        session: SessionId,
        url: &str,
        method: Method,
        confidence: Confidence,
        primary: Option<String>,
    ) -> &mut Finding {
        let position = self
            .indices
            .entry((url.to_owned(), method))
            .or_insert_with(|| {
                let endpoint = Endpoint::new(url, method, Source::Browser);
                self.findings
                    .push(Finding::from_endpoint(session, &endpoint, confidence));
                self.findings.len() - 1
            });
        let finding = &mut self.findings[*position];
        if let Some(location) = primary {
            let provenance = Provenance::new(Source::Browser, Some(location));
            if finding.provenance.location.is_none() {
                finding.provenance = provenance.clone();
                finding.provenances.retain(|proof| proof.location.is_some());
            }
            finding.add_provenance(provenance);
        }
        finding
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_requests_retain_each_distinct_click() {
        let session = SessionId::new();
        let mut endpoints = EndpointFindings::default();
        for click in [
            None,
            Some("click: First"),
            Some("click: Second"),
            Some("click: First"),
        ] {
            endpoints.insert(
                session,
                "https://app.test/data",
                Method::Get,
                Confidence::High,
                click.map(str::to_owned),
            );
        }

        let [finding] = endpoints.findings.as_slice() else {
            panic!("expected one endpoint finding");
        };
        assert_eq!(finding.provenance.location.as_deref(), Some("click: First"));
        let locations: Vec<_> = finding
            .provenances
            .iter()
            .map(|proof| proof.location.as_deref())
            .collect();
        assert_eq!(locations, [Some("click: First"), Some("click: Second")]);
    }
}
