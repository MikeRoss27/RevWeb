// crates/webrev-pipeline/src/engine.rs
//! Builds and runs a pipeline: one tokio task per stage, bounded `mpsc`
//! channels between them, and a drained tail channel for the summary.

use crate::events::PipelineEvent;
use crate::stage::{item_channel, PipelineItem, Stage, StageContext};
use std::sync::Arc;
use tokio::sync::broadcast;
use tokio::task::JoinSet;
use webrev_core::{Result, WebrevError};

/// Capacity of the `broadcast` event channel.
const EVENT_CAPACITY: usize = 256;

/// Outcome of a completed pipeline run.
#[derive(Debug, Clone)]
pub struct PipelineSummary {
    /// Stage names in execution order.
    pub stages: Vec<String>,
    /// Total items that exited the final stage.
    pub items_out: usize,
    /// Of those, how many were findings (post-deduplication).
    pub findings_emitted: usize,
    /// Number of stages that returned an error.
    pub errors: usize,
    /// One `stage: message` entry per failed stage (panics included), so
    /// callers can surface *why* coverage is incomplete instead of only a
    /// count. Empty when every stage succeeded.
    pub error_messages: Vec<String>,
}

/// Fluent builder for a staged pipeline.
pub struct PipelineBuilder {
    stages: Vec<Arc<dyn Stage>>,
    events: broadcast::Sender<PipelineEvent>,
}

impl PipelineBuilder {
    #[must_use]
    pub fn new() -> Self {
        let (events, _rx) = broadcast::channel(EVENT_CAPACITY);
        Self {
            stages: Vec::new(),
            events,
        }
    }

    /// Append a stage. Stages run in insertion order.
    #[must_use]
    pub fn add_stage(mut self, stage: Arc<dyn Stage>) -> Self {
        self.stages.push(stage);
        self
    }

    /// Stage names in execution order.
    #[must_use]
    pub fn stage_names(&self) -> Vec<&'static str> {
        self.stages.iter().map(|s| s.name()).collect()
    }

    /// Subscribe to pipeline events (e.g. from the TUI) before calling
    /// [`run`](Self::run).
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<PipelineEvent> {
        self.events.subscribe()
    }

    /// Clone the event sender, for observers that outlive a single receiver.
    #[must_use]
    pub fn event_sender(&self) -> broadcast::Sender<PipelineEvent> {
        self.events.clone()
    }

    /// Run the pipeline to completion, seeding the first stage with `seed`.
    ///
    /// Returns once every stage task has joined.
    pub async fn run(self, ctx: StageContext, seed: Vec<PipelineItem>) -> Result<PipelineSummary> {
        let n = self.stages.len();
        if n == 0 {
            return Err(WebrevError::Pipeline("pipeline has no stages".into()));
        }
        let stage_names: Vec<String> = self.stages.iter().map(|s| s.name().to_string()).collect();

        // n+1 channels: txs[0]/rxs[0] feeds stage 0; rxs[n] is the drained tail.
        let mut txs = Vec::with_capacity(n + 1);
        let mut rxs = Vec::with_capacity(n + 1);
        for _ in 0..=n {
            let (tx, rx) = item_channel();
            txs.push(tx);
            rxs.push(rx);
        }

        // Engine keeps the source sender; the tail receiver is drained below.
        let source_tx = txs.remove(0); // txs[i] is now the OUT sender for stage i
        let mut final_rx = rxs.pop().expect("n+1 >= 2 receivers exist"); // rxs[i] is IN for stage i

        let mut join: JoinSet<(&'static str, Result<()>)> = JoinSet::new();
        for (stage, (in_rx, out_tx)) in self.stages.into_iter().zip(rxs.into_iter().zip(txs)) {
            let ctx = ctx.clone();
            let events = self.events.clone();
            join.spawn(async move {
                let name = stage.name();
                let result = stage.run(ctx, in_rx, out_tx, events).await;
                (name, result)
            });
        }

        // Feed the seed from a dedicated task, then close the source so
        // stage 0 can terminate. Seeding inline would deadlock once the seed
        // exceeds the channel capacity: the engine would block on `send`
        // while nobody drains the tail, so downstream stages stall on their
        // own full output channels and stage 0 never frees space.
        let feeder = tokio::spawn(async move {
            for item in seed {
                if source_tx.send(item).await.is_err() {
                    break;
                }
            }
        });

        // Drain the tail concurrently with the stages.
        let mut items_out = 0usize;
        let mut findings_emitted = 0usize;
        while let Some(item) = final_rx.recv().await {
            items_out += 1;
            if matches!(item, PipelineItem::Finding(_)) {
                findings_emitted += 1;
            }
        }

        // All stages have now dropped their senders; collect their results.
        // The feeder has either delivered the whole seed or seen stage 0's
        // receiver drop, so it cannot outlive this point by more than a
        // scheduling quantum.
        let _ = feeder.await;
        let mut errors = 0usize;
        let mut error_messages = Vec::new();
        while let Some(joined) = join.join_next().await {
            match joined {
                Ok((_, Ok(()))) => {}
                Ok((name, Err(e))) => {
                    errors += 1;
                    error_messages.push(format!("{name}: {e}"));
                    let _ = self.events.send(PipelineEvent::Error {
                        stage: name.to_owned(),
                        message: e.to_string(),
                    });
                    tracing::warn!(stage = name, error = %e, "stage failed");
                }
                Err(join_err) => {
                    errors += 1;
                    error_messages.push(format!("stage task panicked: {join_err}"));
                    tracing::error!(error = %join_err, "stage task panicked");
                }
            }
        }

        Ok(PipelineSummary {
            stages: stage_names,
            items_out,
            findings_emitted,
            errors,
            error_messages,
        })
    }
}

impl Default for PipelineBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stage::StageContext;
    use crate::stage::{ItemReceiver, ItemSender};
    use async_trait::async_trait;
    use tokio_util::sync::CancellationToken;
    use webrev_core::{Mission, OpsecConfig, Scope};
    use webrev_extract::{ContentKind, ExtractorRegistry};
    use webrev_storage::InMemoryStorage;

    fn ctx() -> StageContext {
        StageContext::new(
            Arc::new(Mission::new(
                "engine-test",
                Scope::new(vec!["example.test".into()], vec![]),
                vec![],
            )),
            Arc::new(OpsecConfig::default()),
            Arc::new(ExtractorRegistry::new()),
            Arc::new(InMemoryStorage::new()),
            CancellationToken::new(),
        )
    }

    fn content(n: usize) -> PipelineItem {
        PipelineItem::Content {
            url: Some(format!("https://example.test/{n}")),
            kind: ContentKind::Html,
            body: String::new(),
            headers: Vec::new(),
            bytes: None,
        }
    }

    struct Passthrough;

    #[async_trait]
    impl Stage for Passthrough {
        fn name(&self) -> &'static str {
            "passthrough"
        }

        async fn run(
            &self,
            _ctx: StageContext,
            mut input: ItemReceiver,
            out: ItemSender,
            _events: broadcast::Sender<PipelineEvent>,
        ) -> Result<()> {
            while let Some(item) = input.recv().await {
                if out.send(item).await.is_err() {
                    break;
                }
            }
            Ok(())
        }
    }

    struct Failing;

    #[async_trait]
    impl Stage for Failing {
        fn name(&self) -> &'static str {
            "failing"
        }

        async fn run(
            &self,
            _ctx: StageContext,
            _input: ItemReceiver,
            _out: ItemSender,
            _events: broadcast::Sender<PipelineEvent>,
        ) -> Result<()> {
            Err(WebrevError::Pipeline("boom".into()))
        }
    }

    struct Panicking;

    #[async_trait]
    impl Stage for Panicking {
        fn name(&self) -> &'static str {
            "panicking"
        }

        async fn run(
            &self,
            _ctx: StageContext,
            _input: ItemReceiver,
            _out: ItemSender,
            _events: broadcast::Sender<PipelineEvent>,
        ) -> Result<()> {
            panic!("stage exploded");
        }
    }

    /// Regression (BUG-14): a seed larger than the inter-stage channel
    /// capacity used to deadlock the engine, which fed the seed inline
    /// before draining the tail.
    #[tokio::test]
    async fn seed_larger_than_channel_capacity_completes() {
        let seed: Vec<_> = (0..crate::stage::CHANNEL_ITEMS * 4 + 17)
            .map(content)
            .collect();
        let expected = seed.len();
        let summary = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            PipelineBuilder::new()
                .add_stage(Arc::new(Passthrough))
                .add_stage(Arc::new(Passthrough))
                .run(ctx(), seed),
        )
        .await
        .expect("pipeline must not deadlock on a large seed")
        .unwrap();
        assert_eq!(summary.items_out, expected);
        assert_eq!(summary.errors, 0);
        assert_eq!(summary.error_messages, [] as [std::string::String; 0]);
    }

    /// ARCH-13: an empty pipeline is an explicit error, never a
    /// silently successful empty scan.
    #[tokio::test]
    async fn empty_pipeline_is_an_error() {
        let err = PipelineBuilder::new()
            .run(ctx(), Vec::new())
            .await
            .expect_err("no stages must fail");
        assert_eq!(err.kind(), webrev_core::ErrorKind::Pipeline);
        assert!(err.to_string().contains("no stages"), "{err}");
    }

    /// ARCH-13: inter-stage channels are bounded — the 257th item
    /// waits instead of queueing unboundedly (backpressure).
    #[tokio::test]
    async fn item_channel_applies_backpressure_at_capacity() {
        let (tx, mut rx) = crate::stage::item_channel();
        for n in 0..crate::stage::CHANNEL_ITEMS {
            tx.send(content(n)).await.expect("within capacity");
        }
        let blocked =
            tokio::time::timeout(std::time::Duration::from_millis(50), tx.send(content(999))).await;
        assert!(blocked.is_err(), "send beyond capacity must wait");
        assert!(rx.recv().await.is_some(), "draining frees a slot");
        tokio::time::timeout(std::time::Duration::from_secs(1), tx.send(content(999)))
            .await
            .expect("send completes after drain")
            .expect("channel open");
    }

    /// Stage failures (BUG-1) must reach the caller as messages, not only
    /// as a count that is easy to ignore.
    #[tokio::test]
    async fn stage_error_and_panic_are_reported_in_summary() {
        for stage in [
            Arc::new(Failing) as Arc<dyn Stage>,
            Arc::new(Panicking) as Arc<dyn Stage>,
        ] {
            let summary = PipelineBuilder::new()
                .add_stage(stage)
                .run(ctx(), Vec::new())
                .await
                .unwrap();
            assert_eq!(summary.errors, 1);
            assert_eq!(summary.error_messages.len(), 1);
        }
        let summary = PipelineBuilder::new()
            .add_stage(Arc::new(Failing))
            .run(ctx(), Vec::new())
            .await
            .unwrap();
        assert!(summary.error_messages[0].contains("failing"));
        assert!(summary.error_messages[0].contains("boom"));
    }
}
