// crates/webrev-report/src/lib.rs
// Justification: the only fallible function documents its error inline, and the
// type names read clearly through the re-exports.
#![allow(clippy::missing_errors_doc, clippy::module_name_repetitions)]

//! `webrev-report`: serializes a completed session into a JSON report.
//!
//! It is intentionally decoupled from storage: callers pass the already-read
//! [`Finding`](webrev_core::Finding)s and [`Endpoint`](webrev_core::Endpoint)s,
//! so this crate depends only on the domain model and `serde`.

pub(crate) mod format;
pub(crate) mod graph;
pub(crate) mod json;
pub(crate) mod openapi;
pub(crate) mod redact;
pub(crate) mod summary;
pub(crate) mod text;

pub use format::{RenderOptions, ReportFormat, ScopeFilter};
pub use graph::{GraphNode, RelationGraph};
pub use json::{SessionReport, MAX_SUPPORTED_SCHEMA_VERSION, SCHEMA_VERSION};
pub use summary::Summary;
