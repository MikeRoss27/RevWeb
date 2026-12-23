// crates/webrev-core/src/model/finding.rs
//! The central unit of output: a `Finding`.
//!
//! Every stage of the pipeline emits `Finding`s; the report crate serializes
//! them; the TUI lists them. Deduplication in the pipeline keys on
//! [`Finding::dedup_key`].

mod kind;
mod severity;
mod types;

pub use kind::FindingKind;
pub use types::{
    Confidence, ConfidenceFactors, FindingStatus, Provenance, Severity, SinkKind, SourceTier,
};

use crate::model::endpoint::Endpoint;
#[cfg(test)]
use crate::model::endpoint::Source;
use crate::model::session::SessionId;
use crate::security::sanitize::{redact_url, Sanitizer};
use serde::{Deserialize, Deserializer, Serialize};
use severity::{endpoint_severity, mcp_tools_severity, vulnerability_severity};
use std::fmt;
use uuid::Uuid;

/// Cap on `Finding::provenances`: a `dedup_key()` that folds many distinct
/// page locations into one finding (most visibly `Endpoint`, whose key
/// ignores the referencing URL) must not grow a `Vec<Provenance>` without
/// bound on a large crawl. The cap trims redundant location strings for an
/// already-proven fact; it does not drop the finding or its evidence.
const MAX_PROVENANCES_PER_FINDING: usize = 50;
const MAX_DETECTORS_PER_FINDING: usize = 64;
const MAX_ADDITIONAL_EVIDENCE_PER_FINDING: usize = 16;

/// A single discovered fact about the target application.
///
/// `Debug` is manual and redacted (RUST-8): `value`, `plaintext`,
/// evidence and URLs can carry live credentials, and a derived
/// `{:?}` in a log line or panic must not spill them. Serialization
/// is unchanged (the report is the deliverable).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: Uuid,
    pub session_id: SessionId,
    pub kind: FindingKind,
    /// The associated URL, if any (endpoints, scripts, forms, source maps).
    pub url: Option<String>,
    /// The payload: endpoint path, fingerprint, form action, etc.
    pub value: String,
    pub confidence: Confidence,
    /// Calibrated 0..=100 confidence score (TECH-11), when the
    /// producer computed one from [`ConfidenceFactors`]. Additive and
    /// optional: absent in legacy reports, and `confidence` (derived
    /// from it via [`Confidence::from_score`]) remains the field
    /// `--min-confidence`/`--fail-on` read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence_score: Option<u8>,
    /// How many near-duplicate observations were clustered into this
    /// finding (TECH-11). 1 for a singleton; absent (= 1) in legacy
    /// reports.
    #[serde(
        default = "default_occurrences",
        skip_serializing_if = "is_single_occurrence"
    )]
    pub occurrences: u32,
    /// Severity assigned by the producer at creation (ARCH-9), when it
    /// knows it. Serialized as `severity`; absent in legacy reports,
    /// where [`Finding::severity`] falls back to the historical
    /// kind/wording derivation. An unrecognized severity string from
    /// a newer binary also falls back instead of failing the read
    /// (RUST-9).
    #[serde(
        default,
        rename = "severity",
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_explicit_severity"
    )]
    pub explicit_severity: Option<Severity>,
    pub provenance: Provenance,
    /// All sources retained when equivalent findings are merged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenances: Vec<Provenance>,
    /// Stable extractor/check identifiers contributing to this result.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detectors: Vec<String>,
    #[serde(default)]
    pub status: FindingStatus,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub justification: String,
    /// Detected plaintext for a [`FindingKind::Secret`]. Always populated by
    /// the secret extractor; absent for other kinds of findings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plaintext: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Box<super::evidence::ProbeEvidence>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_evidence: Vec<super::evidence::ProbeEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<Box<super::evidence::ActiveCoverage>>,
}

fn default_occurrences() -> u32 {
    1
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde skip_serializing_if signature
fn is_single_occurrence(occurrences: &u32) -> bool {
    *occurrences <= 1
}

fn deserialize_explicit_severity<'de, D>(deserializer: D) -> Result<Option<Severity>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    Ok(match raw.as_deref() {
        Some("Info") => Some(Severity::Info),
        Some("Low") => Some(Severity::Low),
        Some("Medium") => Some(Severity::Medium),
        Some("High") => Some(Severity::High),
        Some("Critical") => Some(Severity::Critical),
        _ => None,
    })
}

impl fmt::Debug for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Finding")
            .field("id", &self.id)
            .field("session_id", &self.session_id)
            .field("kind", &self.kind)
            .field("url", &self.url.as_deref().map(redact_url))
            // Secret fingerprints and captured WS payloads are not
            // shown at all: a bare credential in a payload matches no
            // scrub pattern. Other values are scrubbed free text.
            .field(
                "value",
                &match &self.kind {
                    FindingKind::Secret
                    | FindingKind::WebSocketFrame
                    | FindingKind::WebSocketReplay => "<redacted>".to_owned(),
                    _ => Sanitizer::scrub_for_debug(&self.value),
                },
            )
            .field("confidence", &self.confidence)
            .field("confidence_score", &self.confidence_score)
            .field("occurrences", &self.occurrences)
            .field("explicit_severity", &self.explicit_severity)
            .field("severity", &self.severity())
            .field("status", &self.status)
            .field("provenance", &self.provenance)
            .field("provenances", &self.provenances.len())
            .field("detectors", &self.detectors)
            // Free text: length only, a bare secret in prose matches
            // no scrub pattern.
            .field("justification_len", &self.justification.len())
            .field("plaintext", &self.plaintext.as_ref().map(|_| "<redacted>"))
            .field("evidence", &self.evidence)
            .field("additional_evidence", &self.additional_evidence.len())
            .field("coverage", &self.coverage.is_some())
            .finish()
    }
}

impl Finding {
    #[must_use]
    pub fn new(
        session_id: SessionId,
        kind: FindingKind,
        url: Option<String>,
        value: impl Into<String>,
        confidence: Confidence,
        provenance: Provenance,
    ) -> Self {
        let status = match kind {
            FindingKind::Secret | FindingKind::Vulnerability | FindingKind::Idor => {
                FindingStatus::Suspicious
            }
            FindingKind::ScanCoverage => FindingStatus::Inconclusive,
            _ => FindingStatus::Observed,
        };
        Self {
            id: Uuid::new_v4(),
            session_id,
            kind,
            url,
            value: value.into(),
            confidence,
            confidence_score: None,
            occurrences: 1,
            explicit_severity: None,
            provenances: vec![provenance.clone()],
            provenance,
            detectors: Vec::new(),
            status,
            justification: String::new(),
            plaintext: None,
            evidence: None,
            additional_evidence: Vec::new(),
            coverage: None,
        }
    }

    /// Retain one distinct provenance within the per-finding capacity.
    pub fn add_provenance(&mut self, provenance: Provenance) {
        if self.provenances.len() < MAX_PROVENANCES_PER_FINDING
            && !self.provenances.contains(&provenance)
        {
            self.provenances.push(provenance);
        }
    }

    /// Retain independent observations without claiming that repeated leads
    /// constitute proof of exploitability.
    pub fn merge_from(&mut self, other: Self) {
        // A canary observed in a sink (TECH-5, detector
        // `dom-invader-lite`) is a runtime proof of the flow, on par
        // with the template-arithmetic evaluation proof. Computed
        // before `other` is partially moved below.
        let verified_confirmation = other.status == FindingStatus::Confirmed
            && (other.detectors.iter().any(|d| d == "dom-invader-lite")
                || other.evidence.as_ref().is_some_and(|e| {
                    e.verdict == super::evidence::EvidenceVerdict::EvaluationConfirmed
                        && e.check == "template_arithmetic"
                        && e.observations.len() >= 4
                }));
        for provenance in other.provenances.into_iter().chain([other.provenance]) {
            if self.provenances.len() >= MAX_PROVENANCES_PER_FINDING {
                break;
            }
            self.add_provenance(provenance);
        }
        for detector in other.detectors {
            if self.detectors.len() >= MAX_DETECTORS_PER_FINDING {
                break;
            }
            if !self.detectors.contains(&detector) {
                self.detectors.push(detector);
            }
        }
        if other.confidence > self.confidence {
            self.confidence = other.confidence;
        }
        // Clustering (TECH-11): count the folded observations and keep
        // the strongest score; the level follows the score when one
        // exists so a dynamic confirmation lifts the cluster to High.
        self.occurrences = self
            .occurrences
            .saturating_add(other.occurrences)
            .min(1_000_000);
        self.confidence_score = match (self.confidence_score, other.confidence_score) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        if let Some(score) = self.confidence_score {
            self.confidence = self.confidence.max(Confidence::from_score(score));
        }
        // Merged duplicates keep the strongest producer-assigned
        // severity; a legacy duplicate (none) never downgrades it.
        self.explicit_severity = match (self.explicit_severity, other.explicit_severity) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        if verified_confirmation
            || (self.status == FindingStatus::Observed && other.status == FindingStatus::Suspicious)
        {
            self.status = if verified_confirmation {
                FindingStatus::Confirmed
            } else {
                other.status
            };
            self.justification = other.justification;
        }
        if let Some(evidence) = other.evidence {
            if self.evidence.is_none() {
                self.evidence = Some(evidence);
            } else if self.evidence.as_deref() != Some(&evidence)
                && self.additional_evidence.len() < MAX_ADDITIONAL_EVIDENCE_PER_FINDING
                && !self.additional_evidence.contains(&evidence)
            {
                self.additional_evidence.push(*evidence);
            }
        }
        for evidence in other.additional_evidence {
            if self.additional_evidence.len() >= MAX_ADDITIONAL_EVIDENCE_PER_FINDING {
                break;
            }
            if self.evidence.as_deref() != Some(&evidence)
                && !self.additional_evidence.contains(&evidence)
            {
                self.additional_evidence.push(evidence);
            }
        }
    }

    /// Deterministic evidence score, independent of severity. The score ranks
    /// verification strength, not the probability that a target is vulnerable.
    #[must_use]
    pub fn evidence_score(&self) -> u8 {
        match self.status {
            FindingStatus::Confirmed => 95,
            FindingStatus::Inconclusive => 0,
            FindingStatus::Suspicious => match self.confidence {
                Confidence::High => 60,
                Confidence::Medium => 40,
                Confidence::Low => 20,
            },
            FindingStatus::Observed => match self.confidence {
                Confidence::High => 85,
                Confidence::Medium => 70,
                Confidence::Low => 50,
            },
        }
    }

    /// Attach a revealed plaintext secret to this finding (builder style).
    ///
    /// The secret extractor calls this for every detected credential.
    #[must_use]
    pub fn with_plaintext(mut self, plaintext: Option<String>) -> Self {
        self.plaintext = plaintext;
        self
    }

    /// Attach the producer-known severity (builder style, ARCH-9).
    /// Once set, [`severity`](Self::severity) returns it verbatim and
    /// the wording of `value` no longer drives the ranking.
    #[must_use]
    pub fn with_severity(mut self, severity: Severity) -> Self {
        self.explicit_severity = Some(severity);
        self
    }

    /// Attach a calibrated confidence score (TECH-11, builder style),
    /// deriving the [`Confidence`] level from it.
    #[must_use]
    pub fn with_confidence_score(mut self, score: u8) -> Self {
        let score = score.min(100);
        self.confidence_score = Some(score);
        self.confidence = Confidence::from_score(score);
        self
    }

    /// Score for ordering: the calibrated score when present, else a
    /// per-level midpoint so scored and unscored findings interleave
    /// sanely.
    #[must_use]
    pub fn effective_confidence_score(&self) -> u8 {
        self.confidence_score.unwrap_or(match self.confidence {
            Confidence::High => 85,
            Confidence::Medium => 55,
            Confidence::Low => 25,
        })
    }

    /// Build an endpoint finding from an [`Endpoint`].
    #[must_use]
    pub fn from_endpoint(session_id: SessionId, ep: &Endpoint, confidence: Confidence) -> Self {
        Self::new(
            session_id,
            FindingKind::Endpoint,
            Some(ep.url.clone()),
            format!("{} {}", ep.method, ep.url),
            confidence,
            Provenance::new(ep.source, None),
        )
    }

    /// The finding's [`Severity`]: the producer-assigned
    /// `explicit_severity` when present (ARCH-9), otherwise the
    /// historical derivation from kind, confidence and target —
    /// kept for legacy reports and producers that do not assign one.
    /// Secret impact is unknown and uses a fixed high priority;
    /// sensitive endpoints (admin/debug/config/VCS/etc.) are promoted.
    #[must_use]
    pub fn severity(&self) -> Severity {
        if let Some(severity) = self.explicit_severity {
            return severity;
        }
        match &self.kind {
            // Credential scope and privileges are unknown from this scanner's
            // static signal; do not inflate severity from extractor confidence.
            FindingKind::Secret | FindingKind::Idor => Severity::High,
            FindingKind::Endpoint => endpoint_severity(self.url.as_deref().unwrap_or(&self.value)),
            // A recovered schema is exposure, not an evaluated weakness: the
            // same priority as the static shipped-introspection-query signal.
            FindingKind::GraphQl | FindingKind::SourceMap | FindingKind::GraphQlSchema => {
                Severity::Medium
            }
            // Capability exposure is the baseline (same tier as a recovered
            // GraphQL schema); a tool name matching a privileged-verb
            // heuristic (delete/exec/admin/...) raises it, since an
            // anonymous actor who can enumerate one may be able to call it
            // too (tools/call itself is never attempted by this scanner).
            FindingKind::McpTools => mcp_tools_severity(&self.value),
            FindingKind::Form
            | FindingKind::Route
            | FindingKind::WebSocketFrame
            | FindingKind::WebSocketReplay => Severity::Low,
            FindingKind::Parameter
            | FindingKind::HeaderName
            | FindingKind::Link
            | FindingKind::Script
            | FindingKind::Technology
            | FindingKind::Config
            | FindingKind::ScanCoverage
            // Unknown kind from a newer binary: visible but unranked
            // until this binary learns what it means.
            | FindingKind::Other(_) => Severity::Info,
            // The specific weakness (encoded in `value` by the active-scan
            // checks) drives severity more than confidence does here: a
            // missing header is advisory, a credentialed CORS reflection is
            // critical.
            FindingKind::Vulnerability => vulnerability_severity(&self.value),
        }
    }

    /// Resource findings deduplicate by kind + URL; other facts also include
    /// their value so distinct proofs on one page survive. Without a URL the
    /// value is the locus. Repeated endpoints from two extractors merge.
    /// Near-duplicate cluster key for DOM-XSS flows (TECH-11): same
    /// source family, same sink, same page/script — however the
    /// transformation chain between them is worded — is one finding
    /// with counted `occurrences`, while a different source, sink or
    /// page stays a distinct flow. `None` for non-DOM-XSS findings,
    /// whose wording carries the fact itself.
    #[must_use]
    pub fn cluster_key(&self) -> Option<String> {
        let flow = self
            .value
            .strip_prefix("DOM XSS: ")
            .or_else(|| self.value.strip_prefix("DOM XSS (dynamic confirmed): "))?;
        let (origin, sink) = flow.rsplit_once(" -> ")?;
        let source = origin.split(" -> ").next().unwrap_or(origin);
        let page = self
            .url
            .as_deref()
            .or(self.provenance.location.as_deref())
            .unwrap_or_default();
        Some(format!(
            "domxss|{}|{}|{}",
            page,
            source_family(source),
            sink_family(sink)
        ))
    }

    #[must_use]
    pub fn dedup_key(&self) -> String {
        if let Some(cluster) = self.cluster_key() {
            return cluster;
        }
        let locus = self.url.as_deref().unwrap_or(&self.value);
        // A page can expose several technologies, credentials, parameters or
        // vulnerabilities. Keeping only kind+URL would silently lose evidence.
        match &self.kind {
            FindingKind::Endpoint => format!("{}|{}", self.kind.slug(), self.value),
            FindingKind::Link
            | FindingKind::Script
            | FindingKind::Route
            | FindingKind::SourceMap
            | FindingKind::Form => format!("{}|{}", self.kind.slug(), locus),
            _ if self.url.is_some() => format!("{}|{}|{}", self.kind.slug(), locus, self.value),
            _ => format!("{}|{}", self.kind.slug(), locus),
        }
    }
}

/// Normalise a sink label to its family: `el.innerHTML`,
/// `(expr).innerHTML` and the dynamic hook's `innerHTML` are the
/// same sink; `document.write` and `document.writeln` are not.
fn sink_family(sink: &str) -> String {
    let sink = sink.trim().trim_end_matches("()");
    sink.rsplit('.')
        .next()
        .unwrap_or(sink)
        .trim()
        .to_ascii_lowercase()
}

/// Normalise a DOM-XSS source label to its controllability family, so
/// a static `location.hash` flow and a dynamic fragment-canary
/// confirmation of the same sink cluster together (TECH-11/5).
fn source_family(source: &str) -> String {
    let source = source.trim().to_ascii_lowercase();
    if source.contains("hash") || source.contains("fragment") {
        "fragment".to_owned()
    } else if source.contains("search") || source.contains("query") {
        "query".to_owned()
    } else if source.contains("event.data") || source.contains("postmessage") {
        "postmessage".to_owned()
    } else if source.contains("storage") {
        "storage".to_owned()
    } else if source.contains("cookie") {
        "cookie".to_owned()
    } else if source.contains("referrer") {
        "referrer".to_owned()
    } else if source.contains("window.name") {
        "window.name".to_owned()
    } else if source.contains("location")
        || source.contains("document.url")
        || source.contains("documenturi")
        || source.contains("baseuri")
    {
        "url".to_owned()
    } else {
        // Unknown source label: keep its own spelling so distinct
        // sources never merge on sink + page alone.
        source
    }
}

#[cfg(test)]
mod tests {
    include!("finding_tests.rs");
}
