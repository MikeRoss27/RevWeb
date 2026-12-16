// crates/webrev-storage/src/port.rs
//! The storage port: the only interface the rest of the workspace depends on.

use webrev_core::{Endpoint, Finding, Mission, Result, SessionId};

/// Session operations required by the pipeline and applications.
///
/// Synchronous by design (ARCH-8): the sole backend is process-local
/// memory behind a mutex, so the previous `async_trait` surface only
/// bought boxed futures and `.await` noise at every call site. If a
/// genuinely async backend ever appears, it can run this port on a
/// blocking thread or the trait can be revisited then — with a
/// second implementation to justify it.
///
/// Findings and endpoints are inserted **by value** (RUST-7): the
/// store merges or retains the owned value instead of cloning it
/// (secrets included) on every insert.
///
/// All methods return [`webrev_core::Result`]; backends map their native
/// errors into [`webrev_core::WebrevError::Storage`]. Implementations must be
/// `Send + Sync` so a single handle can be shared across pipeline tasks.
pub trait Storage: Send + Sync {
    /// Record a session so findings can reference it. Idempotent.
    fn create_session(&self, mission: &Mission) -> Result<()>;

    /// Record one finding in memory, including detected secret values.
    fn insert_finding(&self, finding: Finding) -> Result<()> {
        let key = finding.dedup_key();
        self.insert_finding_keyed(finding, key)
    }

    /// [`insert_finding`](Self::insert_finding) with a caller-computed
    /// dedup key, so a caller that already needed the key (the store
    /// stage's caps/seen set) does not pay for computing it twice
    /// (RUST-7). The key must be `finding.dedup_key()`.
    fn insert_finding_keyed(&self, finding: Finding, key: String) -> Result<()>;

    /// Record one concrete endpoint for a session.
    fn insert_endpoint(&self, session: SessionId, endpoint: Endpoint) -> Result<()>;

    /// Index a secret fingerprint for a session. Its plaintext lives in the finding.
    fn insert_secret(&self, session: SessionId, fingerprint: &str) -> Result<()>;

    /// The most recently created session, if any. Lets the UX default to "the
    /// last scan" so callers never have to pass a session id by hand.
    fn latest_session(&self) -> Result<Option<SessionId>>;

    /// All findings recorded for a session, in insertion order.
    fn findings_by_session(&self, session: SessionId) -> Result<Vec<Finding>>;

    /// All endpoints recorded for a session.
    fn endpoints_by_session(&self, session: SessionId) -> Result<Vec<Endpoint>>;

    /// Remove every entry belonging to a session (findings, endpoints, secrets,
    /// and the session itself).
    fn cleanup_session(&self, session: SessionId) -> Result<()>;
}
