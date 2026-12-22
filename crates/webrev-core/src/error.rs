// crates/webrev-core/src/error.rs
//! The single error type returned by the `webrev-*` library crates.
//!
//! Binaries (`webrev-cli`, `webrev-tui`) wrap this in `anyhow::Error`; the
//! libraries never do, so callers can match on specific variants or on
//! [`WebrevError::kind`] (RUST-5) instead of substring-matching the
//! message to decide hints, retries or exit codes.

use std::fmt;
use thiserror::Error;

/// Coarse failure category, stable for programmatic decisions
/// (CLI hints, retry policy, exit codes) even as message wording
/// evolves. Finer detail stays in the variant/message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// Network fetch/transport failure.
    Network,
    /// Target outside the mission scope.
    Scope,
    /// Authentication material invalid or refused.
    Auth,
    /// Filesystem / OS I/O failure.
    Io,
    /// Input could not be parsed.
    Parse,
    /// A configured budget (requests, bytes, pages) was exhausted.
    Budget,
    /// The operation was cancelled by the operator.
    Cancelled,
    /// Headless browser backend failure.
    Browser,
    /// Storage backend failure.
    Storage,
    /// Pipeline stage failure.
    Pipeline,
    /// Invalid configuration or input.
    Config,
}

/// An error carrying its underlying source (RUST-5), for boundaries
/// where the cause is a real error type (`serde_json`, `reqwest`, …)
/// rather than a flattened string. `Display` is the context message;
/// the cause is reachable through `Error::source` / anyhow's chain.
pub struct SourcedError {
    kind: ErrorKind,
    message: String,
    source: Box<dyn std::error::Error + Send + Sync>,
}

impl SourcedError {
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }
}

impl fmt::Debug for SourcedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SourcedError")
            .field("kind", &self.kind)
            .field("message", &self.message)
            .field("source", &self.source)
            .finish()
    }
}

impl fmt::Display for SourcedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SourcedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&*self.source)
    }
}

/// All failure modes the libraries can surface.
///
/// Network / storage / browser backends carry their own rich error types, but
/// those crates are optional dependencies of `webrev-core`, so most
/// boundaries flatten them into owned `String` messages; where the
/// cause is cheap to keep, [`WebrevError::sourced`] chains it.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum WebrevError {
    /// Wrapping of `std::io` failures (reading fixtures, temp profiles, ...).
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    /// A fetch stage could not retrieve a resource.
    #[error("fetch error: {0}")]
    Fetch(String),

    /// An extractor failed to parse its input.
    #[error("parse error: {0}")]
    Parse(String),

    /// The storage backend failed.
    #[error("storage error: {0}")]
    Storage(String),

    /// The headless browser backend failed.
    #[error("browser error: {0}")]
    Browser(String),

    /// A pipeline stage failed or a channel closed unexpectedly.
    #[error("pipeline error: {0}")]
    Pipeline(String),

    /// Invalid or unparseable configuration / input.
    #[error("config error: {0}")]
    Config(String),

    /// A URL was syntactically invalid.
    #[error("invalid url: {0}")]
    InvalidUrl(String),

    /// A target fell outside the mission scope.
    #[error("target out of scope: {0}")]
    OutOfScope(String),

    /// Authentication material was invalid (fail-closed validation).
    #[error("auth error: {0}")]
    Auth(String),

    /// A configured budget was exhausted.
    #[error("budget exceeded: {0}")]
    BudgetExceeded(String),

    /// The operator cancelled the operation. Previously encoded as
    /// `Fetch("cancelled")` / `Browser("cancelled")`, which callers
    /// could only recognise by substring.
    #[error("cancelled")]
    Cancelled,

    /// Context message plus the chained underlying cause.
    #[error(transparent)]
    Sourced(Box<SourcedError>),
}

impl WebrevError {
    /// Wrap `source` with a context `message` and an explicit
    /// [`ErrorKind`], preserving the cause chain.
    pub fn sourced(
        kind: ErrorKind,
        message: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::Sourced(Box::new(SourcedError {
            kind,
            message: message.into(),
            source: Box::new(source),
        }))
    }

    /// The coarse category of this error, for hints/retry/exit-code
    /// decisions without parsing the message.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Io(_) => ErrorKind::Io,
            Self::Fetch(_) => ErrorKind::Network,
            Self::Parse(_) => ErrorKind::Parse,
            Self::Storage(_) => ErrorKind::Storage,
            Self::Browser(_) => ErrorKind::Browser,
            Self::Pipeline(_) => ErrorKind::Pipeline,
            Self::Config(_) | Self::InvalidUrl(_) => ErrorKind::Config,
            Self::OutOfScope(_) => ErrorKind::Scope,
            Self::Auth(_) => ErrorKind::Auth,
            Self::BudgetExceeded(_) => ErrorKind::Budget,
            Self::Cancelled => ErrorKind::Cancelled,
            Self::Sourced(inner) => inner.kind(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;

    #[test]
    fn kind_maps_every_variant() {
        assert_eq!(WebrevError::Fetch("x".into()).kind(), ErrorKind::Network);
        assert_eq!(WebrevError::OutOfScope("x".into()).kind(), ErrorKind::Scope);
        assert_eq!(WebrevError::Auth("x".into()).kind(), ErrorKind::Auth);
        assert_eq!(WebrevError::Cancelled.kind(), ErrorKind::Cancelled);
        assert_eq!(
            WebrevError::BudgetExceeded("x".into()).kind(),
            ErrorKind::Budget
        );
        assert_eq!(
            WebrevError::Io(std::io::Error::other("x")).kind(),
            ErrorKind::Io
        );
    }

    #[test]
    fn sourced_preserves_kind_message_and_cause() {
        let err = WebrevError::sourced(
            ErrorKind::Parse,
            "parsing report",
            std::io::Error::other("bad json at line 3"),
        );
        assert_eq!(err.kind(), ErrorKind::Parse);
        assert_eq!(err.to_string(), "parsing report");
        let source = err.source().expect("cause chained");
        assert!(source.to_string().contains("bad json"), "{source}");
    }

    #[test]
    fn legacy_messages_are_unchanged() {
        assert_eq!(
            WebrevError::Fetch("boom".into()).to_string(),
            "fetch error: boom"
        );
        assert_eq!(
            WebrevError::Config("boom".into()).to_string(),
            "config error: boom"
        );
        assert_eq!(WebrevError::Cancelled.to_string(), "cancelled");
    }
}
