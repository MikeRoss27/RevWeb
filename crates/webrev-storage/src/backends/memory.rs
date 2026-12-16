// crates/webrev-storage/src/backends/memory.rs
//! Process-local [`Storage`] for all scans and the TUI.

use crate::port::Storage;
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use webrev_core::{Endpoint, Finding, Mission, Result, SessionId, WebrevError};

#[derive(Default)]
struct State {
    sessions: BTreeMap<SessionId, String>,
    /// Creation order, so `latest_session` can return the newest.
    order: Vec<SessionId>,
    findings: BTreeMap<SessionId, Vec<Finding>>,
    /// Fast lookup into `findings`; vectors remain the canonical ordered data.
    finding_indexes: BTreeMap<SessionId, HashMap<String, usize>>,
    endpoints: BTreeMap<SessionId, Vec<Endpoint>>,
    /// Fast lookup into `endpoints`, keyed exactly like endpoint merging.
    endpoint_indexes: BTreeMap<SessionId, HashMap<(String, webrev_core::Method), usize>>,
    secrets: BTreeMap<SessionId, Vec<String>>,
}

/// A `BTreeMap`-backed store. Cheap to construct, deterministic iteration
/// order, no filesystem writes.
#[derive(Default)]
pub struct InMemoryStorage {
    state: Mutex<State>,
}

impl InMemoryStorage {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|e| WebrevError::Storage(format!("in-memory lock poisoned: {e}")))
    }
}

impl Storage for InMemoryStorage {
    fn create_session(&self, mission: &Mission) -> Result<()> {
        let mut state = self.lock()?;
        if state
            .sessions
            .insert(mission.id, mission.name.clone())
            .is_none()
        {
            state.order.push(mission.id);
        }
        Ok(())
    }

    fn latest_session(&self) -> Result<Option<SessionId>> {
        Ok(self.lock()?.order.last().copied())
    }

    fn insert_finding_keyed(&self, finding: Finding, key: String) -> Result<()> {
        // By value (RUST-7): a merge consumes the duplicate, a new
        // finding is retained as-is — no clone of the finding (or
        // its secret plaintext) on either path, and the dedup key
        // was computed exactly once by the caller.
        let session = finding.session_id;
        let mut state = self.lock()?;
        let position = state
            .finding_indexes
            .get(&session)
            .and_then(|index| index.get(&key))
            .copied();
        let findings = state.findings.entry(session).or_default();
        if let Some(position) = position {
            let existing = findings
                .get_mut(position)
                .expect("finding index points to an existing vector entry");
            existing.merge_from(finding);
        } else {
            let position = findings.len();
            findings.push(finding);
            state
                .finding_indexes
                .entry(session)
                .or_default()
                .insert(key, position);
        }
        Ok(())
    }

    fn insert_endpoint(&self, session: SessionId, endpoint: Endpoint) -> Result<()> {
        let mut state = self.lock()?;
        let key = (endpoint.url.clone(), endpoint.method);
        let position = state
            .endpoint_indexes
            .get(&session)
            .and_then(|index| index.get(&key))
            .copied();
        let endpoints = state.endpoints.entry(session).or_default();
        if let Some(position) = position {
            let existing = endpoints
                .get_mut(position)
                .expect("endpoint index points to an existing vector entry");
            existing.merge_from(&endpoint);
        } else {
            let position = endpoints.len();
            endpoints.push(endpoint);
            state
                .endpoint_indexes
                .entry(session)
                .or_default()
                .insert(key, position);
        }
        Ok(())
    }

    fn insert_secret(&self, session: SessionId, fingerprint: &str) -> Result<()> {
        self.lock()?
            .secrets
            .entry(session)
            .or_default()
            .push(fingerprint.to_owned());
        Ok(())
    }

    fn findings_by_session(&self, session: SessionId) -> Result<Vec<Finding>> {
        Ok(self
            .lock()?
            .findings
            .get(&session)
            .cloned()
            .unwrap_or_default())
    }

    fn endpoints_by_session(&self, session: SessionId) -> Result<Vec<Endpoint>> {
        Ok(self
            .lock()?
            .endpoints
            .get(&session)
            .cloned()
            .unwrap_or_default())
    }

    fn cleanup_session(&self, session: SessionId) -> Result<()> {
        let mut state = self.lock()?;
        state.sessions.remove(&session);
        state.order.retain(|s| *s != session);
        state.findings.remove(&session);
        state.finding_indexes.remove(&session);
        state.endpoints.remove(&session);
        state.endpoint_indexes.remove(&session);
        state.secrets.remove(&session);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use webrev_core::{Confidence, FindingKind, Method, Provenance, Scope, Source};

    #[test]
    fn round_trips_findings_and_cleans_up() {
        let store = InMemoryStorage::new();
        let mission = Mission::new("t", Scope::default(), vec![]);
        store.create_session(&mission).unwrap();

        let f = Finding::new(
            mission.id,
            FindingKind::Endpoint,
            Some("/api/x".into()),
            "GET /api/x",
            Confidence::High,
            Provenance::new(Source::JsAst, None),
        );
        store.insert_finding(f).unwrap();
        store
            .insert_endpoint(
                mission.id,
                Endpoint::new("/api/x", Method::Get, Source::JsAst),
            )
            .unwrap();
        store.insert_secret(mission.id, "fp:abc").unwrap();

        assert_eq!(store.findings_by_session(mission.id).unwrap().len(), 1);
        assert_eq!(store.endpoints_by_session(mission.id).unwrap().len(), 1);

        store.cleanup_session(mission.id).unwrap();
        let remaining = store.findings_by_session(mission.id).unwrap();
        assert_eq!(remaining, Vec::new());
    }

    #[test]
    fn merges_endpoint_observations_by_method_and_url() {
        let store = InMemoryStorage::new();
        let session = SessionId::new();
        let url = "https://example.test/api/users";
        store
            .insert_endpoint(session, Endpoint::new(url, Method::Get, Source::JsAst))
            .unwrap();
        store
            .insert_endpoint(session, Endpoint::new(url, Method::Get, Source::Browser))
            .unwrap();
        store
            .insert_endpoint(session, Endpoint::new(url, Method::Post, Source::JsAst))
            .unwrap();

        let endpoints = store.endpoints_by_session(session).unwrap();
        assert_eq!(endpoints.len(), 2);
        let get = endpoints.iter().find(|e| e.method == Method::Get).unwrap();
        assert_eq!(get.source, Source::Browser);
        assert_eq!(get.confidence.score(), 100);
    }

    #[test]
    fn indexed_findings_merge_provenance_and_keep_insertion_order() {
        let store = InMemoryStorage::new();
        let session = SessionId::new();
        let first = Finding::new(
            session,
            FindingKind::Endpoint,
            Some("/first".into()),
            "GET /first",
            Confidence::Medium,
            Provenance::new(Source::JsAst, Some("a.js:1".into())),
        );
        let mut repeated = first.clone();
        repeated.provenance = Provenance::new(Source::Browser, Some("/first".into()));
        repeated.provenances = vec![repeated.provenance.clone()];
        let second = Finding::new(
            session,
            FindingKind::Endpoint,
            Some("/second".into()),
            "GET /second",
            Confidence::High,
            Provenance::new(Source::JsRegex, Some("b.js:2".into())),
        );

        store.insert_finding(first).unwrap();
        store.insert_finding(second).unwrap();
        store.insert_finding(repeated).unwrap();

        let findings = store.findings_by_session(session).unwrap();
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].value, "GET /first");
        assert_eq!(findings[1].value, "GET /second");
        assert!(findings[0]
            .provenances
            .contains(&Provenance::new(Source::Browser, Some("/first".into()))));
    }

    /// RUST-7: inserting a duplicate by value merges into the
    /// existing row (provenance + confidence), never a second row,
    /// and the keyed path accepts the caller's dedup key.
    #[test]
    fn duplicate_insert_merges_by_value() {
        let store = InMemoryStorage::new();
        let session = SessionId::new();
        let first = Finding::new(
            session,
            FindingKind::Secret,
            None,
            "fp:abc",
            Confidence::Medium,
            Provenance::new(Source::JsRegex, Some("a.js".into())),
        )
        .with_plaintext(Some("canary".into()));
        let mut dup = first.clone();
        dup.confidence = Confidence::High;
        dup.provenance = Provenance::new(Source::JsAst, Some("b.js".into()));
        dup.provenances = vec![dup.provenance.clone()];
        let key = dup.dedup_key();
        store.insert_finding(first).unwrap();
        store.insert_finding_keyed(dup, key).unwrap();
        let findings = store.findings_by_session(session).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].confidence, Confidence::High);
        assert_eq!(findings[0].provenances.len(), 2);
        assert_eq!(findings[0].plaintext.as_deref(), Some("canary"));
    }
}
