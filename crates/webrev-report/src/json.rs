// crates/webrev-report/src/json.rs
//! The top-level JSON report document.

use crate::summary::Summary;
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
use webrev_core::{Endpoint, ErrorKind, Finding, Mission, Result, WebrevError};

/// Report schema this binary writes. v1 = the unversioned legacy
/// shape (no `schema_version` field); v2 adds `schema_version` and
/// the optional explicit finding `severity`. Both are additive, so a
/// v1 reader ignores the new fields and a v2 reader defaults them.
pub const SCHEMA_VERSION: u32 = 2;
/// Highest schema this binary can read. A report claiming more is
/// refused with a clear error on every read path (the check lives
/// in deserialization itself), never half-parsed.
pub const MAX_SUPPORTED_SCHEMA_VERSION: u32 = SCHEMA_VERSION;

fn legacy_schema_version() -> u32 {
    1
}

fn deserialize_schema_version<'de, D>(deserializer: D) -> std::result::Result<u32, D::Error>
where
    D: Deserializer<'de>,
{
    let version = u32::deserialize(deserializer)?;
    if version > MAX_SUPPORTED_SCHEMA_VERSION {
        return Err(serde::de::Error::custom(format!(
            "unsupported report schema_version {version} \
             (this binary supports up to {MAX_SUPPORTED_SCHEMA_VERSION}); \
             upgrade webrev to read this report"
        )));
    }
    Ok(version)
}

/// A complete, serializable session report.
///
/// `Debug` is manual and redacted (RUST-8): the report holds raw
/// findings/endpoints, credentials included, so `{:?}` shows shape
/// and counts, delegating to the redacted `Debug` of its parts.
#[derive(Clone, Serialize, Deserialize)]
pub struct SessionReport {
    /// Report schema version (RUST-9). Absent in legacy reports,
    /// which read as v1.
    #[serde(
        default = "legacy_schema_version",
        deserialize_with = "deserialize_schema_version"
    )]
    pub schema_version: u32,
    /// Version of the tool that produced the report.
    pub tool_version: String,
    pub mission: Mission,
    pub summary: Summary,
    pub endpoints: Vec<Endpoint>,
    pub findings: Vec<Finding>,
    /// Set when credentials were masked on export (see [`SessionReport::redacted`]).
    /// Consumers that replay captured URLs, such as `webrev bola`, refuse such
    /// a report because the original object ids and tokens are gone.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redacted: bool,
}

impl SessionReport {
    /// Assemble a report from a mission and its persisted data.
    #[must_use]
    pub fn build(mission: Mission, findings: Vec<Finding>, endpoints: Vec<Endpoint>) -> Self {
        let mut summary = Summary::from_findings(&findings);
        summary.set_endpoint_scopes(&endpoints);
        Self {
            schema_version: SCHEMA_VERSION,
            tool_version: env!("CARGO_PKG_VERSION").to_owned(),
            mission,
            summary,
            endpoints,
            findings,
            redacted: false,
        }
    }

    /// Pretty JSON for a report that leaves the process: credentials are
    /// masked only when `redact` is true (`--redact`); the default is raw.
    pub fn export_json(&self, redact: bool) -> Result<String> {
        if redact {
            self.redacted().to_json()
        } else {
            self.to_json()
        }
    }

    /// Parse a report from JSON bytes: legacy (unversioned),
    /// current, and unknown-kind reports read fine; a future schema
    /// version is refused clearly. Every CLI read path (report,
    /// compare, bola, ws-replay) goes through here or through the
    /// same deserialization checks.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        serde_json::from_slice(bytes)
            .map_err(|e| WebrevError::sourced(ErrorKind::Parse, "parsing report", e))
    }

    /// Render the report as pretty-printed JSON, exactly as held in memory.
    /// Use [`SessionReport::export_json`] or [`SessionReport::render`] for
    /// anything written to a file, a pipe or a terminal.
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self)
            .map_err(|e| WebrevError::sourced(ErrorKind::Parse, "serializing report", e))
    }
}

impl fmt::Debug for SessionReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionReport")
            .field("schema_version", &self.schema_version)
            .field("tool_version", &self.tool_version)
            .field("mission", &self.mission)
            .field("summary", &self.summary)
            .field("endpoints", &self.endpoints)
            .field("findings", &self.findings)
            .field("redacted", &self.redacted)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use webrev_core::{Confidence, FindingKind, Method, Provenance, Scope, Source};

    #[test]
    fn builds_and_serializes_round_trip() {
        let mission = Mission::new("demo", Scope::new(vec!["x.test".into()], vec![]), vec![]);
        let findings = vec![Finding::new(
            mission.id,
            FindingKind::Endpoint,
            Some("/api".into()),
            "GET /api",
            Confidence::High,
            Provenance::new(Source::JsAst, None),
        )];
        let endpoints = vec![Endpoint::new("/api", Method::Get, Source::JsAst)];

        let report = SessionReport::build(mission, findings, endpoints);
        let json = report.to_json().expect("serialize");
        assert!(json.contains("\"total\": 1"));
        assert!(json.contains("\"endpoint\": 1"));

        // Round-trips back into an equal report.
        let parsed: SessionReport = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.summary, report.summary);
        assert_eq!(parsed.findings.len(), 1);
        assert_eq!(parsed.schema_version, SCHEMA_VERSION);
        assert!(json.contains("\"schema_version\": 2"), "{json}");
    }

    fn legacy_json() -> String {
        let mission = Mission::new("demo", Scope::new(vec!["x.test".into()], vec![]), vec![]);
        let report = SessionReport::build(mission, vec![], vec![]);
        let mut value: serde_json::Value =
            serde_json::from_str(&report.to_json().unwrap()).unwrap();
        value.as_object_mut().unwrap().remove("schema_version");
        value.to_string()
    }

    /// RUST-9: a legacy unversioned report reads as schema v1.
    #[test]
    fn legacy_report_without_schema_version_reads_as_v1() {
        let parsed = SessionReport::from_json(legacy_json().as_bytes()).unwrap();
        assert_eq!(parsed.schema_version, 1);
    }

    /// RUST-9: a future schema is refused clearly on both the
    /// `from_json` path and plain serde deserialization.
    #[test]
    fn future_schema_version_is_refused_cleanly() {
        let mut value: serde_json::Value = serde_json::from_str(&legacy_json()).unwrap();
        value["schema_version"] = serde_json::json!(99);
        let bytes = value.to_string();
        let err = SessionReport::from_json(bytes.as_bytes()).unwrap_err();
        // Context in Display, precise cause in the source chain.
        assert_eq!(err.to_string(), "parsing report");
        assert_eq!(err.kind(), ErrorKind::Parse);
        let cause = std::error::Error::source(&err).expect("chained cause");
        assert!(cause.to_string().contains("schema_version 99"), "{cause}");
        assert!(serde_json::from_str::<SessionReport>(&bytes).is_err());
    }

    /// RUST-9: an unknown finding kind does not kill the report.
    #[test]
    fn unknown_finding_kind_reads_without_crash() {
        let mission = Mission::new("demo", Scope::new(vec!["x.test".into()], vec![]), vec![]);
        let finding = Finding::new(
            mission.id,
            FindingKind::Endpoint,
            Some("/api".into()),
            "GET /api",
            Confidence::High,
            Provenance::new(Source::JsAst, None),
        );
        let report = SessionReport::build(mission, vec![finding], vec![]);
        let json = report
            .to_json()
            .unwrap()
            .replace("\"Endpoint\"", "\"QuantumThing\"");
        let parsed = SessionReport::from_json(json.as_bytes()).unwrap();
        assert_eq!(
            parsed.findings[0].kind,
            webrev_core::FindingKind::Other("QuantumThing".into())
        );
    }

    /// RUST-8: report `{:?}` does not spill a secret plaintext.
    #[test]
    fn debug_does_not_spill_secret_plaintext() {
        let mission = Mission::new("demo", Scope::new(vec!["x.test".into()], vec![]), vec![]);
        let canary = "canary-report-secret-123";
        let finding = Finding::new(
            mission.id,
            FindingKind::Secret,
            None,
            "fp:x",
            Confidence::High,
            Provenance::new(Source::JsRegex, None),
        )
        .with_plaintext(Some(canary.to_owned()));
        let report = SessionReport::build(mission, vec![finding], vec![]);
        let shown = format!("{report:?}");
        assert!(!shown.contains(canary), "{shown}");
        assert!(shown.contains("schema_version"), "{shown}");
    }
}
