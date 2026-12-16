use crate::model::endpoint::Source;
use crate::security::sanitize::Sanitizer;
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;

/// How confident the extractor is that a finding is real and relevant.
/// Deserialization is tolerant (RUST-9): an unknown future value
/// reads as `Low`, never inflating certainty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl<'de> Deserialize<'de> for Confidence {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(match String::deserialize(deserializer)?.as_str() {
            "Medium" => Self::Medium,
            "High" => Self::High,
            _ => Self::Low,
        })
    }
}

/// Evidentiary state, independent of impact and extractor confidence.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    #[default]
    Observed,
    Suspicious,
    Confirmed,
    /// Also the tolerant-read fallback for an unknown future value:
    /// never claim more than the evidence state we understand.
    #[serde(other)]
    Inconclusive,
}

impl FindingStatus {
    #[must_use]
    pub fn slug(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Suspicious => "suspicious",
            Self::Confirmed => "confirmed",
            Self::Inconclusive => "inconclusive",
        }
    }
}

/// How *interesting* a finding is to an operator — orthogonal to [`Confidence`]
/// (which is about certainty). Ordered `Info < Low < Medium < High < Critical`,
/// so findings sort naturally by priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Short stable slug for persistence and JSON/TUI labels.
    #[must_use]
    pub fn slug(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Fixed-width uppercase tag for aligned table/TUI columns.
    #[must_use]
    pub fn tag(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Low => "LOW ",
            Self::Medium => "MED ",
            Self::High => "HIGH",
            Self::Critical => "CRIT",
        }
    }
}

impl Confidence {
    #[must_use]
    pub fn slug(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    /// Level for a calibrated score (TECH-11): `>= 80` High,
    /// `>= 45` Medium, else Low. `--min-confidence` and `--fail-on`
    /// keep reading the level, so their behaviour is unchanged; the
    /// score only refines ordering inside a level.
    #[must_use]
    pub fn from_score(score: u8) -> Self {
        match score {
            80..=u8::MAX => Self::High,
            45..=79 => Self::Medium,
            _ => Self::Low,
        }
    }
}

/// How attacker-controlled a DOM-XSS source is (TECH-11 factor).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceTier {
    /// `location.*`, `document.URL`, `event.data`, …: the attacker
    /// chooses the value on a visit/message.
    Direct,
    /// `document.cookie`/`referrer`, storage, `window.name`, …:
    /// attacker influence needs a prior step.
    Conditional,
    /// Unverified source (regex lead, unknown provenance).
    Unknown,
}

/// The context a sink interprets its value in (TECH-11 factor).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkKind {
    Html,
    Code,
    Navigation,
    Other,
}

/// Explainable inputs to the calibrated confidence score (TECH-11).
/// The score is a sum of named contributions ([`Self::contributions`]),
/// not a probability: it ranks candidates so a strong flow sorts
/// above a weak one inside the same [`Confidence`] level, and every
/// point can be audited back to a factor. Calibration preserves the
/// historical levels: direct source into an HTML/code sink is High
/// (88), laundered or conditional flows are Medium, an unverified
/// lead is Low.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent named factors, by design
pub struct ConfidenceFactors {
    pub source_tier: SourceTier,
    /// The sink argument *is* the source expression, not a value
    /// laundered through variables/transformations.
    pub direct: bool,
    /// A contextual encoder/sanitizer touched the value but does not
    /// neutralise it in this sink's context (e.g. HTML-encoded into
    /// `eval`).
    pub partial_sanitizer: bool,
    pub sink: SinkKind,
    /// A canary was observed reaching the sink at runtime (TECH-5):
    /// proof, not a candidate.
    pub dynamically_confirmed: bool,
    /// The call target was resolved as a union of several possible
    /// callees (TECH-4 dispatch): the flow may not be the taken one.
    pub ambiguous_target: bool,
}

impl ConfidenceFactors {
    /// Named point contributions, in order. Their sum (clamped to
    /// 0..=100) is [`Self::score`]; a dynamic confirmation short-
    /// circuits to a flat 98 regardless of the static factors.
    #[must_use]
    pub fn contributions(&self) -> Vec<(&'static str, i16)> {
        if self.dynamically_confirmed {
            return vec![("dynamically_confirmed", 98)];
        }
        let mut parts = vec![("base", 35)];
        parts.push((
            "source_tier",
            match self.source_tier {
                SourceTier::Direct => 30,
                SourceTier::Conditional => 12,
                SourceTier::Unknown => 0,
            },
        ));
        if self.direct {
            parts.push(("direct", 15));
        }
        parts.push((
            "sink_context",
            match self.sink {
                SinkKind::Html | SinkKind::Code => 8,
                SinkKind::Other => 2,
                // Navigation additionally needs a dangerous scheme.
                SinkKind::Navigation => 0,
            },
        ));
        if self.partial_sanitizer {
            parts.push(("partial_sanitizer", -20));
        }
        if self.ambiguous_target {
            parts.push(("ambiguous_target", -15));
        }
        parts
    }

    #[must_use]
    pub fn score(&self) -> u8 {
        let total: i16 = self.contributions().iter().map(|(_, points)| points).sum();
        u8::try_from(total.clamp(0, 100)).unwrap_or(0)
    }

    #[must_use]
    pub fn level(&self) -> Confidence {
        Confidence::from_score(self.score())
    }
}

/// Audit trail for a finding: which extractor produced it and (optionally) the
/// precise location it came from.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Provenance {
    pub source: Source,
    /// Free-form locator, e.g. the script URL or `line:col`.
    pub location: Option<String>,
}

impl fmt::Debug for Provenance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Provenance")
            .field("source", &self.source)
            .field(
                "location",
                &self.location.as_deref().map(Sanitizer::scrub_for_debug),
            )
            .finish()
    }
}

impl Provenance {
    #[must_use]
    pub fn new(source: Source, location: Option<String>) -> Self {
        Self { source, location }
    }
}
