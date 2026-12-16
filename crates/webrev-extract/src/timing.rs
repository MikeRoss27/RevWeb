// crates/webrev-extract/src/timing.rs
//! Opt-in per-extractor timing for [`ExtractorRegistry::run`].
//!
//! Timing is off by default. [`ExtractorRegistry::enable_timing`] turns it on;
//! [`ExtractorRegistry::timings`] returns the aggregate afterwards. The
//! default path is compiled as a no-op sink, so an un-timed scan performs no
//! clock reads.
//!
//! [`ExtractorRegistry::run`]: crate::ExtractorRegistry::run
//! [`ExtractorRegistry::enable_timing`]: crate::ExtractorRegistry::enable_timing
//! [`ExtractorRegistry::timings`]: crate::ExtractorRegistry::timings

use crate::traits::ContentKind;
use std::collections::BTreeMap;
use std::time::Duration;

/// Total time and call count for one extractor on one content kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractorTiming {
    /// Extractor identifier (`Extractor::name`).
    pub extractor: &'static str,
    /// Kind of the content the extractor was handed.
    pub kind: ContentKind,
    /// Number of invocations.
    pub calls: u64,
    /// Summed wall time across those invocations.
    pub total: Duration,
}

/// Per-extractor timing accumulator, keyed by extractor name and content kind.
#[derive(Debug, Clone, Default)]
pub struct ExtractorTimings {
    entries: BTreeMap<(&'static str, ContentKind), (u64, Duration)>,
}

impl ExtractorTimings {
    /// An empty accumulator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add one invocation. `extractor` is the stable extractor name.
    pub(crate) fn record(&mut self, extractor: &'static str, kind: ContentKind, elapsed: Duration) {
        let entry = self
            .entries
            .entry((extractor, kind))
            .or_insert((0, Duration::ZERO));
        entry.0 += 1;
        entry.1 += elapsed;
    }

    /// Fold another accumulator into this one. The registry collects
    /// per-run timings locally and merges afterwards, so parallel
    /// extraction never serialises on the shared timing lock.
    pub(crate) fn merge(&mut self, other: ExtractorTimings) {
        for (key, (calls, total)) in other.entries {
            let entry = self.entries.entry(key).or_insert((0, Duration::ZERO));
            entry.0 += calls;
            entry.1 += total;
        }
    }

    /// `true` when no extractor has run yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Aggregated entries, hottest first (descending total time, then name and
    /// content kind for deterministic ties).
    #[must_use]
    pub fn entries(&self) -> Vec<ExtractorTiming> {
        let mut entries: Vec<ExtractorTiming> = self
            .entries
            .iter()
            .map(|(&(extractor, kind), &(calls, total))| ExtractorTiming {
                extractor,
                kind,
                calls,
                total,
            })
            .collect();
        entries.sort_by(|a, b| {
            b.total
                .cmp(&a.total)
                .then_with(|| a.extractor.cmp(b.extractor))
                .then_with(|| a.kind.cmp(&b.kind))
        });
        entries
    }

    /// The report as stderr-ready lines: a header, one aligned row per
    /// extractor/content pair, and a grand total.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        let entries = self.entries();
        let mut lines = Vec::with_capacity(entries.len() + 2);
        lines.push("extractor timing:".to_owned());
        let (mut calls, mut total) = (0u64, Duration::ZERO);
        for entry in &entries {
            calls += entry.calls;
            total += entry.total;
            lines.push(format_row(
                entry.extractor,
                entry.kind.label(),
                entry.calls,
                entry.total,
            ));
        }
        lines.push(format_row("total", "", calls, total));
        lines
    }
}

fn format_row(extractor: &str, kind: &str, calls: u64, total: Duration) -> String {
    format!(
        "  {extractor:<12} {kind:<10} {calls:>6} calls {:>10.3} ms",
        total.as_secs_f64() * 1000.0
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry<'a>(entries: &'a [ExtractorTiming], name: &str) -> &'a ExtractorTiming {
        entries
            .iter()
            .find(|e| e.extractor == name)
            .unwrap_or_else(|| panic!("missing {name}"))
    }

    #[test]
    fn records_aggregate_per_extractor_and_kind() {
        let mut timings = ExtractorTimings::new();
        timings.record(
            "js-ast",
            ContentKind::JavaScript,
            Duration::from_micros(100),
        );
        timings.record(
            "js-ast",
            ContentKind::JavaScript,
            Duration::from_micros(250),
        );
        timings.record("html", ContentKind::Html, Duration::from_micros(40));
        timings.record("js-ast", ContentKind::Html, Duration::from_micros(10));

        let entries = timings.entries();
        assert_eq!(entries.len(), 3);

        let js = entry(&entries, "js-ast");
        // Two JS inputs plus one HTML cascade: JS entry keeps their own kind.
        assert_eq!(js.kind, ContentKind::JavaScript);
        assert_eq!(js.calls, 2);
        assert_eq!(js.total, Duration::from_micros(350));

        let js_in_html = entries
            .iter()
            .find(|e| e.extractor == "js-ast" && e.kind == ContentKind::Html)
            .expect("js-ast on html");
        assert_eq!(js_in_html.calls, 1);
        assert_eq!(js_in_html.total, Duration::from_micros(10));

        // Hottest first.
        assert_eq!(entries[0].extractor, "js-ast");
        assert_eq!(entries[0].kind, ContentKind::JavaScript);
    }

    #[test]
    fn lines_are_aligned_and_end_with_the_grand_total() {
        let mut timings = ExtractorTimings::new();
        timings.record("html", ContentKind::Html, Duration::from_millis(2));
        timings.record("js-ast", ContentKind::JavaScript, Duration::from_millis(1));
        timings.record("js-ast", ContentKind::JavaScript, Duration::from_millis(1));

        let lines = timings.lines();
        assert_eq!(lines[0], "extractor timing:");
        assert_eq!(lines.len(), 4);
        assert!(lines[1].contains("html"), "{lines:?}");
        assert!(lines[1].contains("html "), "{lines:?}");
        assert!(lines[2].contains("js-ast"), "{lines:?}");
        assert!(lines[2].contains("2 calls"), "{lines:?}");
        assert!(lines[3].contains("total"), "{lines:?}");
        assert!(lines[3].contains("3 calls"), "{lines:?}");
        assert!(lines[3].contains("4.000 ms"), "{lines:?}");
    }

    #[test]
    fn empty_report_still_prints_header_and_zero_total() {
        let lines = ExtractorTimings::new().lines();
        assert_eq!(lines[0], "extractor timing:");
        assert!(lines[1].contains("0 calls"), "{lines:?}");
    }
}
