//! The crawl frontier: what the fetch stage pops next.
//!
//! Two strategies, both deterministic. `Bfs` is a `VecDeque` behind the same
//! interface the pre-existing crawler used (`push_back`/`pop_front`), kept
//! byte-for-byte as a regression baseline. `BestFirst` is a `BinaryHeap`
//! ordered on signals already available at discovery time — depth (shallower
//! first) and resource kind (scripts/source maps before plain links, since
//! they tend to reveal more endpoints per fetch than a navigation page) —
//! with discovery order as the final tie-break so that, within the same
//! depth and kind, candidates are still served oldest-first rather than
//! starved indefinitely. There is no learned/adaptive scoring here: see
//! `docs/asgc-plan.md` for why that is deliberately out of scope for now.
//!
//! # What the ordering guarantees, and what it does not
//!
//! Guaranteed: one total, deterministic order `(depth, kind, discovery seq)`.
//! Within a single `(depth, kind)` tier service is FIFO, and a finite frontier
//! always drains completely. Not guaranteed: fairness *across* tiers. A deeper
//! candidate is never aged or promoted, so it can wait behind an arbitrary
//! amount of shallower work and, once `max_pages` is exhausted, never be served
//! at all. In a bounded crawl the wait is finite (each depth level's supply is
//! finite once shallower fetches stop), but "finite" is not "served within the
//! budget".

use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap, VecDeque};
use webrev_core::CrawlerStrategy;

/// What a crawl candidate was discovered as. Only affects `BestFirst`
/// ordering; `Bfs` ignores it entirely, matching prior behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ResourceHint {
    /// `<script src>`, a manifest/service-worker reference, or a recovered
    /// source map: content, not navigation.
    Script,
    /// An `<a href>` link: may or may not lead anywhere useful.
    Link,
}

/// A queued, not-yet-fetched URL.
#[derive(Debug, Clone)]
pub(super) struct Candidate {
    pub url: String,
    pub depth: usize,
    /// JS-asset chain depth (TECH-8): 0 for seeds/navigation, 1 for a
    /// script a page references, +1 per chunk hop. Bounded by
    /// `OpsecConfig::max_asset_depth` at discovery time.
    pub asset_depth: usize,
}

/// Total ordering used by `BestFirst`. Declaration order is comparison
/// order: shallower depth wins first, then scripts over links, then older
/// discovery order (lower `seq`) — so `#[derive(Ord)]` alone expresses the
/// whole priority rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Score {
    depth_rev: Reverse<usize>,
    is_script: u8,
    seq_rev: Reverse<u64>,
}

pub(super) struct HeapEntry {
    candidate: Candidate,
    score: Score,
}

impl PartialEq for HeapEntry {
    fn eq(&self, other: &Self) -> bool {
        self.score == other.score
    }
}
impl Eq for HeapEntry {}
impl PartialOrd for HeapEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for HeapEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.score.cmp(&other.score)
    }
}

/// The crawl frontier. Each pushed candidate carries the sequence number it
/// was discovered at, so `BestFirst` can still break ties by discovery
/// order without a separate fairness module.
/// Frontier bounds (BUG-3): a page linking to a million URLs must not
/// queue a million candidates. Drops are counted, never silent; the
/// fetch stage reports them as incomplete coverage.
pub(super) const MAX_FRONTIER_ENTRIES: usize = 100_000;
pub(super) const MAX_FRONTIER_BYTES: usize = 64 * 1024 * 1024;

pub(super) struct Frontier {
    inner: FrontierInner,
    queued: BTreeSet<String>,
    len: usize,
    bytes: usize,
    dropped: usize,
}

enum FrontierInner {
    Bfs(VecDeque<Candidate>),
    BestFirst(BinaryHeap<HeapEntry>),
}

impl Frontier {
    pub fn new(strategy: CrawlerStrategy) -> Self {
        Self {
            queued: BTreeSet::new(),
            inner: match strategy {
                CrawlerStrategy::Bfs => FrontierInner::Bfs(VecDeque::new()),
                CrawlerStrategy::BestFirst => FrontierInner::BestFirst(BinaryHeap::new()),
            },
            len: 0,
            bytes: 0,
            dropped: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Candidates refused by the frontier bounds so far.
    pub fn dropped(&self) -> usize {
        self.dropped
    }

    /// Seed the frontier with the mission's seeds, in order, at depth 0.
    /// Each seed gets its own sequence number so `BestFirst` still breaks
    /// ties between seeds by their listed order, not arbitrarily.
    pub fn seed(strategy: CrawlerStrategy, seeds: impl IntoIterator<Item = String>) -> Self {
        let mut frontier = Self::new(strategy);
        for (seq, url) in seeds.into_iter().enumerate() {
            let _ = frontier.push(
                Candidate {
                    url,
                    depth: 0,
                    asset_depth: 0,
                },
                ResourceHint::Link,
                seq as u64,
            );
        }
        frontier
    }

    /// Record candidates dropped by an upstream discovery bound.
    pub fn note_dropped(&mut self, count: usize) {
        self.dropped += count;
    }

    /// Push a candidate discovered at `seq` (a monotonically increasing
    /// discovery counter the caller owns — see `fetch/mod.rs`).
    /// Queue a candidate unless the frontier bounds refuse it. Returns
    /// whether it was queued; bound refusals increment
    /// [`Self::dropped`], duplicates of a queued URL do not.
    pub fn push(&mut self, candidate: Candidate, hint: ResourceHint, seq: u64) -> bool {
        // The same URL discovered from many pages queues once:
        // duplicates must not consume the frontier bound and then
        // report truncation for a handful of unique candidates.
        if self.queued.contains(&candidate.url) {
            return false;
        }
        if self.len >= MAX_FRONTIER_ENTRIES
            || self.bytes.saturating_add(candidate.url.len()) > MAX_FRONTIER_BYTES
        {
            self.dropped += 1;
            return false;
        }
        self.queued.insert(candidate.url.clone());
        self.len += 1;
        self.bytes += candidate.url.len();
        match &mut self.inner {
            FrontierInner::Bfs(queue) => queue.push_back(candidate),
            FrontierInner::BestFirst(heap) => {
                let score = Score {
                    depth_rev: Reverse(candidate.depth),
                    is_script: u8::from(hint == ResourceHint::Script),
                    seq_rev: Reverse(seq),
                };
                heap.push(HeapEntry { candidate, score });
            }
        }
        true
    }

    pub fn pop(&mut self) -> Option<Candidate> {
        let candidate = match &mut self.inner {
            FrontierInner::Bfs(queue) => queue.pop_front(),
            FrontierInner::BestFirst(heap) => heap.pop().map(|entry| entry.candidate),
        }?;
        self.queued.remove(&candidate.url);
        self.len -= 1;
        self.bytes = self.bytes.saturating_sub(candidate.url.len());
        Some(candidate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(url: &str, depth: usize) -> Candidate {
        Candidate {
            url: url.to_owned(),
            depth,
            asset_depth: 0,
        }
    }

    #[test]
    fn bfs_is_strict_fifo_regardless_of_hint() {
        let mut f = Frontier::new(CrawlerStrategy::Bfs);
        let _ = f.push(cand("a", 0), ResourceHint::Link, 0);
        let _ = f.push(cand("b", 0), ResourceHint::Script, 1);
        let _ = f.push(cand("c", 5), ResourceHint::Script, 2);
        let order: Vec<_> = std::iter::from_fn(|| f.pop()).map(|c| c.url).collect();
        assert_eq!(order, ["a", "b", "c"]);
    }

    #[test]
    fn best_first_prefers_shallower_depth() {
        let mut f = Frontier::new(CrawlerStrategy::BestFirst);
        let _ = f.push(cand("deep", 3), ResourceHint::Script, 0);
        let _ = f.push(cand("shallow", 0), ResourceHint::Link, 1);
        assert_eq!(f.pop().unwrap().url, "shallow");
        assert_eq!(f.pop().unwrap().url, "deep");
    }

    #[test]
    fn best_first_prefers_scripts_over_links_at_same_depth() {
        let mut f = Frontier::new(CrawlerStrategy::BestFirst);
        let _ = f.push(cand("link", 1), ResourceHint::Link, 0);
        let _ = f.push(cand("script", 1), ResourceHint::Script, 1);
        assert_eq!(f.pop().unwrap().url, "script");
        assert_eq!(f.pop().unwrap().url, "link");
    }

    #[test]
    fn best_first_breaks_ties_by_discovery_order_oldest_first() {
        let mut f = Frontier::new(CrawlerStrategy::BestFirst);
        let _ = f.push(cand("first", 0), ResourceHint::Link, 0);
        let _ = f.push(cand("second", 0), ResourceHint::Link, 1);
        let _ = f.push(cand("third", 0), ResourceHint::Link, 2);
        let order: Vec<_> = std::iter::from_fn(|| f.pop()).map(|c| c.url).collect();
        assert_eq!(order, ["first", "second", "third"]);
    }

    #[test]
    fn best_first_within_a_tier_is_fifo_across_interleaved_pushes() {
        // The fairness guarantee the design actually provides: among
        // candidates with the same (depth, hint), service is oldest-first,
        // no matter how many better-tier candidates are pushed between them.
        let mut f = Frontier::new(CrawlerStrategy::BestFirst);
        let _ = f.push(cand("link-old", 1), ResourceHint::Link, 0);
        let _ = f.push(cand("script-old", 1), ResourceHint::Script, 1);
        let _ = f.push(cand("link-new", 1), ResourceHint::Link, 2);
        let _ = f.push(cand("script-new", 1), ResourceHint::Script, 3);
        let order: Vec<_> = std::iter::from_fn(|| f.pop()).map(|c| c.url).collect();
        assert_eq!(order, ["script-old", "script-new", "link-old", "link-new"]);
    }

    #[test]
    fn best_first_drains_a_finite_frontier_completely() {
        // Priority only reorders, it never drops: with a finite queue every
        // candidate is eventually popped exactly once. This says nothing
        // about how long one waits while new better-tier work keeps arriving.
        let mut f = Frontier::new(CrawlerStrategy::BestFirst);
        for seq in 0..64u64 {
            let depth = (seq % 4) as usize;
            let hint = if seq % 3 == 0 {
                ResourceHint::Script
            } else {
                ResourceHint::Link
            };
            let _ = f.push(cand(&format!("u{seq}"), depth), hint, seq);
        }
        let mut seen = std::collections::BTreeSet::new();
        while let Some(c) = f.pop() {
            assert!(seen.insert(c.url));
        }
        assert_eq!(seen.len(), 64);
    }

    #[test]
    fn best_first_does_not_age_deep_candidates_across_tiers() {
        // Honest limit, pinned on purpose rather than claimed as a guarantee:
        // `seq` only breaks ties inside one (depth, hint) tier. However old a
        // deep candidate is, it gets no promotion while shallower work keeps
        // arriving. In a bounded crawl this cannot loop forever (each depth
        // level's supply is finite once shallower fetches stop), but the page
        // budget can be exhausted before the deep candidate is ever served.
        let mut f = Frontier::new(CrawlerStrategy::BestFirst);
        let _ = f.push(cand("old-deep", 3), ResourceHint::Script, 0);
        for seq in 1..=32u64 {
            let _ = f.push(cand("new-shallow", 0), ResourceHint::Link, seq);
            assert_eq!(f.pop().unwrap().url, "new-shallow");
        }
        // Once the shallow supply stops, the deep candidate is served.
        assert_eq!(f.pop().unwrap().url, "old-deep");
    }

    #[test]
    fn frontier_duplicates_queue_once_without_counting_as_dropped() {
        let mut f = Frontier::new(CrawlerStrategy::Bfs);
        assert!(f.push(cand("https://ex.com/a", 1), ResourceHint::Link, 0));
        for seq in 1..1000 {
            assert!(!f.push(cand("https://ex.com/a", 1), ResourceHint::Link, seq));
        }
        assert_eq!(f.dropped(), 0);
        assert_eq!(f.pop().unwrap().url, "https://ex.com/a");
        assert!(f.pop().is_none());
        // After popping, the URL may queue again (visited filtering is
        // the caller's job).
        assert!(f.push(cand("https://ex.com/a", 1), ResourceHint::Link, 1000));
    }

    #[test]
    fn frontier_cap_drops_and_counts() {
        let mut f = Frontier::new(CrawlerStrategy::Bfs);
        // One URL larger than the byte bound is refused outright.
        let huge = "x".repeat(MAX_FRONTIER_BYTES + 1);
        assert!(!f.push(cand(&huge, 0), ResourceHint::Link, 0));
        assert_eq!(f.dropped(), 1);
        assert!(f.pop().is_none());
        // Under the bound, behaviour is unchanged.
        assert!(f.push(cand("a", 0), ResourceHint::Link, 1));
        assert_eq!(f.pop().unwrap().url, "a");
        assert_eq!(f.dropped(), 1);
    }
}
