// crates/webrev-pipeline/src/stage.rs
//! The `Stage` abstraction, the item that flows between stages, and the shared
//! context handed to every stage.

use crate::events::PipelineEvent;
use async_trait::async_trait;
use std::sync::Arc;
use tokio::sync::{broadcast, mpsc, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use webrev_core::{Finding, Mission, OpsecConfig, Result, SessionId};
use webrev_extract::{ContentKind, ExtractorRegistry};
use webrev_storage::Storage;

/// The unit that travels between stages.
///
/// A bare `Finding` cannot carry a fetched body to the (network-free)
/// extraction stage, so the channel is polymorphic: fetch emits `Content`,
/// extract turns `Content` into `Finding`s, and store consumes `Finding`s.
/// `Debug` is manual and redacted (RUST-8): content bodies and
/// headers are fetched target data.
#[derive(Clone)]
pub enum PipelineItem {
    /// Raw fetched content awaiting extraction.
    Content {
        url: Option<String>,
        kind: ContentKind,
        /// The raw body text. Empty for binary content (e.g. `ContentKind::Wasm`):
        /// a binary body is never lossily decoded to UTF-8, it is carried in
        /// `bytes` instead.
        body: String,
        /// HTTP response headers, if any (empty for recovered/inline content).
        headers: Vec<(String, String)>,
        /// Raw bytes of this content, when it is binary (e.g. a fetched
        /// `.wasm` module). `None` for text content.
        bytes: Option<Vec<u8>>,
    },
    /// A produced finding flowing toward storage.
    Finding(Finding),
}

/// Item capacity of an inter-stage channel.
pub const CHANNEL_ITEMS: usize = 256;
/// Approximate byte capacity of an inter-stage channel (BUG-3). Items are
/// charged by payload size, so 256 queued 20 MiB bodies can no longer
/// pin gigabytes: the channel holds at most ~64 MiB of payload, and
/// senders feel backpressure instead.
pub const CHANNEL_BYTES: usize = 64 * 1024 * 1024;
const CHANNEL_UNIT: usize = 64 * 1024;
const CHANNEL_UNITS: usize = CHANNEL_BYTES / CHANNEL_UNIT;

impl std::fmt::Debug for PipelineItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Content {
                url,
                kind,
                body,
                headers,
                bytes,
            } => f
                .debug_struct("Content")
                .field("url", &url.as_deref().map(webrev_core::redact_url))
                .field("kind", kind)
                .field("body_len", &body.len())
                .field(
                    "headers",
                    &headers.iter().map(|(k, _)| k).collect::<Vec<_>>(),
                )
                .field("bytes_len", &bytes.as_ref().map(Vec::len))
                .finish(),
            Self::Finding(finding) => f.debug_tuple("Finding").field(finding).finish(),
        }
    }
}

impl PipelineItem {
    /// Approximate payload bytes, for channel accounting.
    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        match self {
            Self::Content {
                url,
                body,
                headers,
                bytes,
                ..
            } => {
                body.len()
                    + bytes.as_ref().map_or(0, Vec::len)
                    + url.as_ref().map_or(0, String::len)
                    + headers
                        .iter()
                        .map(|(n, v)| n.len() + v.len())
                        .sum::<usize>()
            }
            Self::Finding(finding) => finding_approx_bytes(finding),
        }
    }

    fn channel_units(&self) -> u32 {
        let units = self.approx_bytes().div_ceil(CHANNEL_UNIT).max(1);
        u32::try_from(units.min(CHANNEL_UNITS)).unwrap_or(u32::MAX)
    }
}

/// Approximate payload bytes of one finding.
#[must_use]
pub fn finding_approx_bytes(finding: &Finding) -> usize {
    fn evidence_bytes(evidence: &webrev_core::ProbeEvidence) -> usize {
        evidence.check.len()
            + evidence.parameter.as_ref().map_or(0, String::len)
            + evidence.limitation.len()
            + evidence.diff.iter().map(String::len).sum::<usize>()
            + evidence
                .observations
                .iter()
                .map(|o| {
                    o.role.len()
                        + o.method.len()
                        + o.url.len()
                        + o.content_type.len()
                        + o.excerpt.len()
                        + o.body.len()
                        + 128
                })
                .sum::<usize>()
    }
    let mut total = finding.value.len()
        + finding.url.as_ref().map_or(0, String::len)
        + finding.plaintext.as_ref().map_or(0, String::len)
        + finding.justification.len()
        + finding.detectors.iter().map(String::len).sum::<usize>()
        + 256;
    if let webrev_core::FindingKind::Other(kind) = &finding.kind {
        total += kind.len();
    }
    for provenance in std::iter::once(&finding.provenance).chain(&finding.provenances) {
        total += provenance.location.as_ref().map_or(0, String::len) + 64;
    }
    if let Some(evidence) = &finding.evidence {
        total += evidence_bytes(evidence);
    }
    for evidence in &finding.additional_evidence {
        total += evidence_bytes(evidence);
    }
    if let Some(coverage) = &finding.coverage {
        total +=
            coverage.checks.keys().map(String::len).sum::<usize>() + coverage.checks.len() * 128;
    }
    total
}

/// Sending half of a byte-bounded inter-stage channel. `send` waits for
/// both an item slot and byte budget; the permit travels with the item
/// and is released when the receiver takes it.
#[derive(Clone)]
pub struct ItemSender {
    tx: mpsc::Sender<(PipelineItem, OwnedSemaphorePermit)>,
    budget: Arc<Semaphore>,
}

impl ItemSender {
    /// Queue `item`, waiting for channel capacity. `Err` when the
    /// receiving stage has gone away.
    pub async fn send(
        &self,
        item: PipelineItem,
    ) -> std::result::Result<(), Box<mpsc::error::SendError<PipelineItem>>> {
        let units = item.channel_units();
        let Ok(permit) = self.budget.clone().acquire_many_owned(units).await else {
            return Err(Box::new(mpsc::error::SendError(item)));
        };
        self.tx
            .send((item, permit))
            .await
            .map_err(|e| Box::new(mpsc::error::SendError(e.0 .0)))
    }
}

/// Receiving half of a byte-bounded inter-stage channel.
pub struct ItemReceiver {
    rx: mpsc::Receiver<(PipelineItem, OwnedSemaphorePermit)>,
}

impl ItemReceiver {
    /// Next item, or `None` when every sender has dropped.
    pub async fn recv(&mut self) -> Option<PipelineItem> {
        self.rx.recv().await.map(|(item, _permit)| item)
    }

    /// Non-blocking receive, for draining after a stage has finished.
    pub fn try_recv(&mut self) -> std::result::Result<PipelineItem, mpsc::error::TryRecvError> {
        self.rx.try_recv().map(|(item, _permit)| item)
    }
}

/// One byte-bounded inter-stage channel.
#[must_use]
pub fn item_channel() -> (ItemSender, ItemReceiver) {
    let (tx, rx) = mpsc::channel(CHANNEL_ITEMS);
    (
        ItemSender {
            tx,
            budget: Arc::new(Semaphore::new(CHANNEL_UNITS)),
        },
        ItemReceiver { rx },
    )
}

/// Shared, cheaply-cloneable handles available to every stage.
#[derive(Clone)]
pub struct StageContext {
    pub mission: Arc<Mission>,
    pub opsec: Arc<OpsecConfig>,
    pub session_id: SessionId,
    pub registry: Arc<ExtractorRegistry>,
    pub storage: Arc<dyn Storage>,
    pub cancel: CancellationToken,
}

impl StageContext {
    #[must_use]
    pub fn new(
        mission: Arc<Mission>,
        opsec: Arc<OpsecConfig>,
        registry: Arc<ExtractorRegistry>,
        storage: Arc<dyn Storage>,
        cancel: CancellationToken,
    ) -> Self {
        let session_id = mission.id;
        Self {
            mission,
            opsec,
            session_id,
            registry,
            storage,
            cancel,
        }
    }
}

/// A single processing stage.
///
/// `run` consumes items from `input`, forwards or produces items on `out`, and
/// publishes progress on `events`. A stage returns when `input` is exhausted
/// (its upstream dropped the sender) or when `ctx.cancel` fires. Dropping `out`
/// on return propagates shutdown downstream.
#[async_trait]
pub trait Stage: Send + Sync {
    /// Stable name used in events and logs.
    fn name(&self) -> &'static str;

    /// Run the stage to completion.
    async fn run(
        &self,
        ctx: StageContext,
        input: ItemReceiver,
        out: ItemSender,
        events: broadcast::Sender<PipelineEvent>,
    ) -> Result<()>;
}
