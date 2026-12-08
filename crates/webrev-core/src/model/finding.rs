// crates/webrev-core/src/model/finding.rs
//! The central unit of output: a `Finding`.
//!
//! Every stage of the pipeline emits `Finding`s; the report crate serializes
//! them; the TUI lists them. Deduplication in the pipeline keys on
//! [`Finding::dedup_key`].

use crate::model::endpoint::{Endpoint, Source};
use crate::model::session::SessionId;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Cap on `Finding::provenances`: a `dedup_key()` that folds many distinct
/// page locations into one finding (most visibly `Endpoint`, whose key
/// ignores the referencing URL) must not grow a `Vec<Provenance>` without
/// bound on a large crawl. The cap trims redundant location strings for an
/// already-proven fact; it does not drop the finding or its evidence.
const MAX_PROVENANCES_PER_FINDING: usize = 50;

/// The category of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FindingKind {
    /// A reachable API / network endpoint.
    Endpoint,
    /// A credential-like token. The stored `value` is a fingerprint; the
    /// detected credential is always kept in `plaintext` for analysis.
    Secret,
    /// A `sourceMappingURL` reference to a JS source map.
    SourceMap,
    /// An HTML `<form>` and its action target.
    Form,
    /// A hyperlink (`<a href>`) worth noting.
    Link,
    /// A referenced script resource.
    Script,
    /// A client-side (SPA router) route path.
    Route,
    /// A GraphQL operation (query / mutation / subscription).
    GraphQl,
    /// A detected technology, framework, or SaaS/BaaS (e.g. React, Supabase).
    Technology,
    /// A request parameter / JSON body key / form field name (fuzz wordlist).
    Parameter,
    /// An embedded configuration constant, feature flag, or app-manifest
    /// setting (e.g. a `baseURL`/`apiVersion` property, a `DEBUG` flag, a web
    /// app manifest's `start_url`).
    Config,
    /// A WebSocket frame payload observed during a dynamic scan. Captured so
    /// an operator can replay the exchange with a tool of their choosing
    /// (webrev itself only observes; it does not resend traffic).
    WebSocketFrame,
    /// An active-probe replay or bounded mutation of a captured
    /// [`Self::WebSocketFrame`]: verbatim resend to check reproducibility, or
    /// a field substitution resent under a second account. Never a
    /// vulnerability verdict by itself — a cross-account match is reported as
    /// [`Self::Idor`] instead, with this kind reserved for the executed
    /// probe's own proof (observed response, refusal, or inconclusive). See
    /// `webrev_pipeline::active::ws_replay`.
    WebSocketReplay,
    /// An active-probe result: a concrete, observed weakness (missing
    /// security header, CORS misconfiguration, open redirect, reflected or
    /// error-signalled injection, exposed sensitive file). See
    /// [`crate::model::finding::Severity`] for how the specific issue maps
    /// to a priority.
    Vulnerability,
    /// A resource that returned a successful response without the
    /// mission's authentication material attached (IDOR-lite / broken
    /// access control signal).
    Idor,
    /// Actual active-probe coverage, including failed and skipped work.
    ScanCoverage,
    /// A GraphQL schema recovered via a live introspection probe (query
    /// and mutation field names, type count). Distinct from
    /// [`FindingKind::GraphQl`], which is a client-side operation name
    /// extracted statically, never fetched over the network.
    GraphQlSchema,
    /// An MCP tool list recovered via an unauthenticated `initialize` +
    /// `tools/list` handshake (tool names, descriptions, and the subset
    /// whose name matches a privileged-verb heuristic). Both calls are
    /// read-only per the MCP specification (capability negotiation and
    /// enumeration, never `tools/call`), the same justification
    /// [`FindingKind::GraphQlSchema`] relies on for its own POST exception.
    McpTools,
}

impl FindingKind {
    /// Short stable slug, used for dedup keys and JSON/TUI labels.
    #[must_use]
    pub fn slug(self) -> &'static str {
        match self {
            Self::Endpoint => "endpoint",
            Self::Secret => "secret",
            Self::SourceMap => "sourcemap",
            Self::Form => "form",
            Self::Link => "link",
            Self::Script => "script",
            Self::Route => "route",
            Self::GraphQl => "graphql",
            Self::Technology => "technology",
            Self::Parameter => "parameter",
            Self::Config => "config",
            Self::WebSocketFrame => "ws_frame",
            Self::WebSocketReplay => "ws_replay",
            Self::Vulnerability => "vulnerability",
            Self::Idor => "idor",
            Self::ScanCoverage => "scan_coverage",
            Self::GraphQlSchema => "graphql_schema",
            Self::McpTools => "mcp_tools",
        }
    }
}

/// How confident the extractor is that a finding is real and relevant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

/// Evidentiary state, independent of impact and extractor confidence.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    #[default]
    Observed,
    Suspicious,
    Confirmed,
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
}

/// Audit trail for a finding: which extractor produced it and (optionally) the
/// precise location it came from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Provenance {
    pub source: Source,
    /// Free-form locator, e.g. the script URL or `line:col`.
    pub location: Option<String>,
}

impl Provenance {
    #[must_use]
    pub fn new(source: Source, location: Option<String>) -> Self {
        Self { source, location }
    }
}

/// A single discovered fact about the target application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: Uuid,
    pub session_id: SessionId,
    pub kind: FindingKind,
    /// The associated URL, if any (endpoints, scripts, forms, source maps).
    pub url: Option<String>,
    /// The payload: endpoint path, fingerprint, form action, etc.
    pub value: String,
    pub confidence: Confidence,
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
        for provenance in other.provenances.into_iter().chain([other.provenance]) {
            if self.provenances.len() >= MAX_PROVENANCES_PER_FINDING {
                break;
            }
            self.add_provenance(provenance);
        }
        for detector in other.detectors {
            if !self.detectors.contains(&detector) {
                self.detectors.push(detector);
            }
        }
        if other.confidence > self.confidence {
            self.confidence = other.confidence;
        }
        let verified_confirmation = other.status == FindingStatus::Confirmed
            && other.evidence.as_ref().is_some_and(|e| {
                e.verdict == super::evidence::EvidenceVerdict::EvaluationConfirmed
                    && e.check == "template_arithmetic"
                    && e.observations.len() >= 4
            });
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
                && !self.additional_evidence.contains(&evidence)
            {
                self.additional_evidence.push(*evidence);
            }
        }
        for evidence in other.additional_evidence {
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

    /// Derive the finding's [`Severity`] from its kind, confidence, and target.
    ///
    /// Severity is computed on demand (not stored) so the ruleset can evolve
    /// without re-scanning. Secret impact is unknown and uses a fixed high
    /// priority; sensitive endpoints (admin/debug/config/VCS/etc.) are promoted.
    #[must_use]
    pub fn severity(&self) -> Severity {
        match self.kind {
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
            | FindingKind::Link
            | FindingKind::Script
            | FindingKind::Technology
            | FindingKind::Config
            | FindingKind::ScanCoverage => Severity::Info,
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
    #[must_use]
    pub fn dedup_key(&self) -> String {
        let locus = self.url.as_deref().unwrap_or(&self.value);
        // A page can expose several technologies, credentials, parameters or
        // vulnerabilities. Keeping only kind+URL would silently lose evidence.
        match self.kind {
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

/// Markers in an endpoint path that signal a sensitive / high-value target.
const SENSITIVE_MARKERS: &[&str] = &[
    "admin",
    "internal",
    "debug",
    "actuator",
    "/.git",
    "/.env",
    "config",
    "backup",
    "swagger",
    "api-docs",
    "graphql",
    "token",
    "secret",
    "password",
    "passwd",
    "oauth",
    "/sso",
    "upload",
    "console",
    "phpmyadmin",
    "wp-admin",
    ".sql",
    ".bak",
    "/private",
];

/// True when the path contains a `/v<digits>` version segment (e.g. `/v1/`).
fn has_version_segment(path: &str) -> bool {
    path.split('/').any(|seg| {
        seg.len() >= 2 && seg.starts_with('v') && seg[1..].bytes().all(|b| b.is_ascii_digit())
    })
}

/// Map an active-scan vulnerability's `value` text to a severity, by the
/// stable marker phrase each check in `webrev-pipeline::active` writes into
/// it. Keeping the mapping here (next to `endpoint_severity`) means the
/// ruleset can evolve without touching the checks that produce the findings.
fn vulnerability_severity(value: &str) -> Severity {
    let v = value.to_ascii_lowercase();
    if v.contains("cors") && v.contains("credentials") {
        Severity::Critical
    } else if v.contains("sql injection")
        || v.contains("exposed sensitive file")
        || v.contains("template expression evaluation")
        || v.contains("path traversal")
        || v.contains("subdomain takeover")
    {
        Severity::High
    } else if v.contains("open redirect")
        || v.contains("reflected parameter")
        || v.contains("cors misconfiguration")
        || v.contains("crlf")
        || v.contains("graphql introspection")
    {
        Severity::Medium
    } else if v.contains("command injection timing signal") {
        // Two independently scaled delays net of a non-executing control is
        // a strong execution signal, even though timing stays a side channel
        // (see EvidenceVerdict::TimingCorrelated) rather than a deterministic
        // proof like template_arithmetic's.
        Severity::High
    } else {
        // SSRF-sink and prototype-pollution leads, missing headers/cookies and
        // other advisory observations remain Low until confirmed dynamically.
        Severity::Low
    }
}

fn mcp_tools_severity(value: &str) -> Severity {
    if value.contains("\"privileged_tools\":[]") || !value.contains("\"privileged_tools\":[") {
        Severity::Medium
    } else {
        Severity::High
    }
}

fn endpoint_severity(target: &str) -> Severity {
    let t = target.to_ascii_lowercase();
    if SENSITIVE_MARKERS.iter().any(|m| t.contains(m)) {
        Severity::High
    } else if t.contains("/api") || t.contains("/rest/") || has_version_segment(&t) {
        Severity::Medium
    } else {
        Severity::Low
    }
}

#[cfg(test)]
mod tests {
    include!("finding_tests.rs");
}
