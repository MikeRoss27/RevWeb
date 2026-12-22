// crates/webrev-core/src/lib.rs
// Justification: for an MVP domain crate we do not require a `# Errors`/`# Panics`
// prose section on every fallible function, and type names that echo the module
// name (e.g. `error::WebrevError`) read fine via the crate re-exports below.
#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::module_name_repetitions
)]

//! `webrev-core`: the pure domain layer shared by every other crate.
//!
//! It contains no network, filesystem, or async code — only the data model
//! (`Finding`, `Endpoint`, `Mission`), the error type, and two cross-cutting
//! security utilities (`sanitize`, `opsec`) that the rest of the workspace
//! builds on.

pub mod brand;
pub mod color;
pub mod error;
pub mod model;
pub mod security;

pub use error::{ErrorKind, WebrevError};
pub use model::endpoint::{Endpoint, EndpointConfidence, EndpointScope, Method, Source};
pub use model::evidence::{
    ActiveCoverage, CheckCoverage, EvidenceVerdict, ProbeEvidence, ResponseObservation,
};
pub use model::finding::{
    Confidence, ConfidenceFactors, Finding, FindingKind, FindingStatus, Provenance, Severity,
    SinkKind, SourceTier,
};
pub use model::normalize::{normalize_url, normalize_url_with_pattern};
pub use model::resolve::EndpointResolver;
pub use model::session::{Mission, Scope, SessionId};
pub use security::auth::{
    auth_origin_allows, auth_origins_from_seeds, canonical_origin, AuthConfig,
};
pub use security::opsec::{
    ActiveLimits, CrawlerStrategy, DnsPolicy, EgressPolicy, MissionProfile, OpsecConfig,
    RotationPolicy,
};
pub use security::sanitize::{redact_url, Sanitizer, SessionKey};

/// Convenience alias used throughout the workspace libraries.
pub type Result<T> = std::result::Result<T, WebrevError>;
