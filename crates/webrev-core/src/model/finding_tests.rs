    use super::*;
    use crate::model::endpoint::Method;
    use crate::model::session::SessionId;

    #[test]
    fn severity_ranks_secrets_and_sensitive_endpoints() {
        let sid = SessionId::new();
        let secret = Finding::new(
            sid,
            FindingKind::Secret,
            None,
            "fp:x",
            Confidence::High,
            Provenance::new(Source::JsRegex, None),
        );
        assert_eq!(secret.severity(), Severity::High);

        let mk_ep = |url: &str| {
            Finding::new(
                sid,
                FindingKind::Endpoint,
                Some(url.into()),
                format!("GET {url}"),
                Confidence::Low,
                Provenance::new(Source::JsAst, None),
            )
        };
        assert_eq!(mk_ep("https://x/admin/users").severity(), Severity::High);
        assert_eq!(mk_ep("https://x/api/v1/me").severity(), Severity::Medium);
        assert_eq!(mk_ep("https://x/about").severity(), Severity::Low);

        let param = Finding::new(
            sid,
            FindingKind::Parameter,
            None,
            "q",
            Confidence::Low,
            Provenance::new(Source::JsRegex, None),
        );
        assert_eq!(param.severity(), Severity::Info);
        // Severity ordering is usable for sorting.
        assert!(Severity::Critical > Severity::Info);
    }

    #[test]
    fn vulnerability_and_idor_severity_ranked_by_weakness() {
        let sid = SessionId::new();
        let mk_vuln = |value: &str| {
            Finding::new(
                sid,
                FindingKind::Vulnerability,
                None,
                value,
                Confidence::High,
                Provenance::new(Source::Active, None),
            )
        };
        assert_eq!(
            mk_vuln("CORS misconfiguration: arbitrary Origin reflected with credentials allowed")
                .severity(),
            Severity::Critical
        );
        assert_eq!(
            mk_vuln("possible SQL injection: database error signature returned").severity(),
            Severity::High
        );
        assert_eq!(
            mk_vuln("open redirect via 'next' parameter").severity(),
            Severity::Medium
        );
        assert_eq!(
            mk_vuln("missing security header(s): X-Frame-Options").severity(),
            Severity::Low
        );
        // Active checks added later map through the same marker phrases.
        assert_eq!(
            mk_vuln(
                "possible path traversal / local file inclusion: /etc/passwd contents returned for 'file' parameter"
            )
            .severity(),
            Severity::High
        );
        assert_eq!(
            mk_vuln("possible subdomain takeover (GitHub Pages)").severity(),
            Severity::High
        );
        assert_eq!(
            mk_vuln(
                "possible CRLF / header injection: injected response header observed via 'q' parameter"
            )
            .severity(),
            Severity::Medium
        );
        assert_eq!(
            mk_vuln("graphql introspection enabled: __schema returned over GET").severity(),
            Severity::Medium
        );
        assert_eq!(
            mk_vuln("possible SSRF sink: parameter accepts a URL ('url', URL value reflected in response)")
                .severity(),
            Severity::Low
        );
        assert_eq!(
            mk_vuln(
                "possible prototype pollution: server error triggered by '__proto__[webrevpp]=1'"
            )
            .severity(),
            Severity::Low
        );

        let idor = Finding::new(
            sid,
            FindingKind::Idor,
            None,
            "no auth required",
            Confidence::Medium,
            Provenance::new(Source::Active, None),
        );
        assert_eq!(idor.severity(), Severity::High);
    }

    #[test]
    fn dedup_key_preserves_method_and_ignores_source() {
        let sid = SessionId::new();
        let a = Finding::from_endpoint(
            sid,
            &Endpoint::new("https://x/api/v1", Method::Get, Source::Html),
            Confidence::Medium,
        );
        let b = Finding::from_endpoint(
            sid,
            &Endpoint::new("https://x/api/v1", Method::Post, Source::JsAst),
            Confidence::High,
        );
        // GET and POST are different observed routes even on one URL.
        assert_ne!(a.dedup_key(), b.dedup_key());
    }

    #[test]
    fn dedup_key_falls_back_to_value() {
        let sid = SessionId::new();
        let f = Finding::new(
            sid,
            FindingKind::Secret,
            None,
            "fp:deadbeef",
            Confidence::High,
            Provenance::new(Source::JsRegex, None),
        );
        assert_eq!(f.dedup_key(), "secret|fp:deadbeef");
    }

    #[test]
    fn same_page_can_keep_multiple_technologies_and_proofs() {
        for kind in [
            FindingKind::Technology,
            FindingKind::Vulnerability,
            FindingKind::Parameter,
        ] {
            let mk = |value| {
                Finding::new(
                    SessionId::new(),
                    kind.clone(),
                    Some("https://x/page".into()),
                    value,
                    Confidence::High,
                    Provenance::new(Source::Html, None),
                )
            };
            assert_ne!(mk("one").dedup_key(), mk("two").dedup_key());
            assert_eq!(mk("one").dedup_key(), mk("one").dedup_key());
        }
    }

    #[test]
    fn merging_retains_sources_and_does_not_promote_signals_to_confirmed() {
        let session = SessionId::new();
        let mut first = Finding::new(
            session,
            FindingKind::Vulnerability,
            Some("https://x.test/a".into()),
            "possible SSRF",
            Confidence::Low,
            Provenance::new(Source::JsRegex, Some("a.js".into())),
        );
        let mut second = Finding::new(
            session,
            FindingKind::Vulnerability,
            Some("https://x.test/a".into()),
            "possible SSRF",
            Confidence::High,
            Provenance::new(Source::Active, Some("GET /a".into())),
        );
        second.detectors.push("ssrf_signal".into());
        first.merge_from(second);
        assert_eq!(first.provenances.len(), 2);
        assert_eq!(first.detectors, ["ssrf_signal"]);
        assert_eq!(first.confidence, Confidence::High);
        assert_eq!(first.status, FindingStatus::Suspicious);
        assert_eq!(first.evidence_score(), 60);
    }

    #[test]
    fn classification_is_independent_of_severity() {
        let f = Finding::new(
            SessionId::new(),
            FindingKind::Secret,
            None,
            "fp:abc",
            Confidence::High,
            Provenance::new(Source::JsAst, None),
        );
        assert_eq!(f.severity(), Severity::High);
        assert_eq!(f.status, FindingStatus::Suspicious);
    }

    #[test]
    fn repeated_merges_keep_each_independent_evidence_once() {
        use crate::model::evidence::{EvidenceVerdict, ProbeEvidence};

        let mut original = Finding::new(
            SessionId::new(),
            FindingKind::Vulnerability,
            Some("https://fixture.test/a".into()),
            "possible SSRF",
            Confidence::Medium,
            Provenance::new(Source::Active, None),
        );
        let proof = |check: &str| ProbeEvidence {
            check: check.into(),
            parameter: Some("url".into()),
            verdict: EvidenceVerdict::Signal,
            observations: Vec::new(),
            limitation: "Observation only; exploitation not established".into(),
            diff: Vec::new(),
        };
        let first = proof("response_difference");
        let second = proof("url_reflection");
        original.evidence = Some(Box::new(first.clone()));

        let mut repeated = original.clone();
        repeated.evidence = Some(Box::new(second.clone()));
        // Reports can carry the same observation in either evidence field.
        repeated.additional_evidence = vec![first.clone(), second.clone()];
        for _ in 0..32 {
            original.merge_from(repeated.clone());
        }
        assert_eq!(original.evidence.as_deref(), Some(&first));
        assert_eq!(original.additional_evidence, [second]);
        assert_eq!(original.status, FindingStatus::Suspicious);
        assert_eq!(original.provenances.len(), 1);
    }

    #[test]
    fn merge_from_caps_provenances_on_a_large_crawl() {
        let mut target = Finding::new(
            SessionId::new(),
            FindingKind::Endpoint,
            Some("https://x.test/api/common".into()),
            "GET /api/common",
            Confidence::High,
            Provenance::new(Source::JsAst, Some("page-0.html".into())),
        );
        for i in 1..(MAX_PROVENANCES_PER_FINDING + 50) {
            let other = Finding::new(
                SessionId::new(),
                FindingKind::Endpoint,
                Some("https://x.test/api/common".into()),
                "GET /api/common",
                Confidence::High,
                Provenance::new(Source::JsAst, Some(format!("page-{i}.html"))),
            );
            target.merge_from(other);
        }
        assert_eq!(target.provenances.len(), MAX_PROVENANCES_PER_FINDING);
    }

    #[test]
    fn merge_from_caps_detectors_and_additional_evidence() {
        use crate::model::evidence::{EvidenceVerdict, ProbeEvidence};

        let mut target = Finding::new(
            SessionId::new(),
            FindingKind::Vulnerability,
            Some("https://x.test/a".into()),
            "possible SSRF",
            Confidence::Medium,
            Provenance::new(Source::Active, None),
        );
        for i in 0..200 {
            let mut other = target.clone();
            other.detectors = vec![format!("detector-{i}")];
            other.evidence = Some(Box::new(ProbeEvidence {
                check: format!("check-{i}"),
                parameter: None,
                verdict: EvidenceVerdict::Signal,
                observations: Vec::new(),
                limitation: String::new(),
                diff: Vec::new(),
            }));
            target.merge_from(other);
        }
        assert_eq!(target.detectors.len(), MAX_DETECTORS_PER_FINDING);
        assert_eq!(
            target.additional_evidence.len(),
            MAX_ADDITIONAL_EVIDENCE_PER_FINDING
        );
    }

    /// ARCH-9: a legacy report finding (no `severity` field) keeps
    /// the historical wording-derived severity.
    #[test]
    fn legacy_finding_without_severity_field_keeps_derived_severity() {
        let json = format!(
            r#"{{"id":"{}","session_id":"{}","kind":"Vulnerability","url":null,
                 "value":"possible SQL injection: error","confidence":"High",
                 "provenance":{{"source":"Active","location":null}}}}"#,
            Uuid::new_v4(),
            SessionId::new()
        );
        let finding: Finding = serde_json::from_str(&json).unwrap();
        assert_eq!(finding.explicit_severity, None);
        assert_eq!(finding.severity(), Severity::High);
    }

    /// ARCH-9: an explicit severity survives rewording that would
    /// have changed the substring derivation, and round-trips.
    #[test]
    fn explicit_severity_survives_rewording_and_round_trips() {
        let finding = Finding::new(
            SessionId::new(),
            FindingKind::Vulnerability,
            None,
            "totally reworded weakness, no marker phrase",
            Confidence::High,
            Provenance::new(Source::Active, None),
        )
        .with_severity(Severity::Critical);
        assert_eq!(finding.severity(), Severity::Critical);
        let json = serde_json::to_string(&finding).unwrap();
        assert!(json.contains(r#""severity":"Critical""#), "{json}");
        let back: Finding = serde_json::from_str(&json).unwrap();
        assert_eq!(back.severity(), Severity::Critical);
        // Unknown future severity string: fall back, never fail.
        let future = json.replace("Critical", "Catastrophic");
        let back: Finding = serde_json::from_str(&future).unwrap();
        assert_eq!(back.explicit_severity, None);
    }

    /// RUST-9: an unknown kind from a newer binary is preserved
    /// verbatim, ranks Info, and re-serializes identically.
    #[test]
    fn unknown_kind_is_preserved_verbatim() {
        let json = format!(
            r#"{{"id":"{}","session_id":"{}","kind":"QuantumThing","url":null,
                 "value":"x","confidence":"Low",
                 "provenance":{{"source":"Active","location":null}}}}"#,
            Uuid::new_v4(),
            SessionId::new()
        );
        let finding: Finding = serde_json::from_str(&json).unwrap();
        assert_eq!(finding.kind, FindingKind::Other("QuantumThing".into()));
        assert_eq!(finding.kind.slug(), "QuantumThing");
        assert_eq!(finding.severity(), Severity::Info);
        let out = serde_json::to_string(&finding).unwrap();
        assert!(out.contains(r#""kind":"QuantumThing""#), "{out}");
    }

    /// RUST-8: `{:?}` never shows the plaintext canary or a token in
    /// the URL/value, but stays useful (kind, severity, host).
    #[test]
    fn debug_redacts_secrets_but_stays_useful() {
        let canary = "canary-secret-9f8e7d6c5b";
        let mut finding = Finding::new(
            SessionId::new(),
            FindingKind::Secret,
            Some(format!("https://api.example.test/v1?token={canary}")),
            format!("fp:abc authorization: Bearer {canary}"),
            Confidence::High,
            Provenance::new(
                Source::JsRegex,
                Some(format!("https://cdn.example.test/app.js?key={canary}")),
            ),
        )
        .with_plaintext(Some(canary.to_owned()));
        finding.justification = format!("leaked {canary}");
        let shown = format!("{finding:?} {finding:#?}");
        assert!(!shown.contains(canary), "canary leaked: {shown}");
        assert!(shown.contains("Secret"), "{shown}");
        assert!(shown.contains("High"), "{shown}");
        assert!(shown.contains("api.example.test"), "{shown}");
        // Serialization is untouched: the report keeps the plaintext.
        let json = serde_json::to_string(&finding).unwrap();
        assert!(json.contains(canary));
    }

    /// TECH-11: the calibrated score orders strong above weak and its
    /// contributions explain the total; historical levels preserved.
    #[test]
    fn confidence_score_orders_and_explains() {
        let strong = ConfidenceFactors {
            source_tier: SourceTier::Direct,
            direct: true,
            partial_sanitizer: false,
            sink: SinkKind::Html,
            dynamically_confirmed: false,
            ambiguous_target: false,
        };
        let laundered = ConfidenceFactors {
            direct: false,
            ..strong
        };
        let conditional = ConfidenceFactors {
            source_tier: SourceTier::Conditional,
            direct: false,
            ..strong
        };
        let weak = ConfidenceFactors {
            source_tier: SourceTier::Unknown,
            direct: false,
            partial_sanitizer: true,
            sink: SinkKind::Navigation,
            dynamically_confirmed: false,
            ambiguous_target: true,
        };
        let confirmed = ConfidenceFactors {
            dynamically_confirmed: true,
            ..weak
        };
        assert_eq!(strong.score(), 88);
        assert_eq!(strong.level(), Confidence::High);
        assert_eq!(laundered.level(), Confidence::Medium);
        assert!(strong.score() > laundered.score());
        assert!(laundered.score() > conditional.score());
        assert!(conditional.score() > weak.score());
        assert_eq!(weak.level(), Confidence::Low);
        assert_eq!(confirmed.score(), 98);
        assert_eq!(confirmed.level(), Confidence::High);
        let explained: i16 = strong.contributions().iter().map(|(_, p)| p).sum();
        assert_eq!(explained, i16::from(strong.score()));
        // Partial sanitizer and ambiguity each cost points.
        let partial = ConfidenceFactors {
            partial_sanitizer: true,
            sink: SinkKind::Code,
            ..laundered
        };
        assert!(partial.score() < laundered.score());
    }

    /// TECH-11: near-duplicate DOM-XSS wording clusters (occurrences
    /// counted); distinct source/sink/page flows stay separate; a
    /// dynamic confirmation clusters with its static candidate and
    /// lifts it to Confirmed/High.
    #[test]
    fn domxss_near_duplicates_cluster_distinct_flows_do_not() {
        let sid = SessionId::new();
        let mk = |value: &str, page: &str| {
            Finding::new(
                sid,
                FindingKind::Config,
                None,
                value,
                Confidence::Medium,
                Provenance::new(Source::JsAst, Some(page.to_owned())),
            )
        };
        let mut a = mk(
            "DOM XSS: location.hash -> slice -> el.innerHTML",
            "https://x/app.js",
        )
        .with_confidence_score(73);
        let b = mk(
            "DOM XSS: location.hash -> decodeURIComponent -> el.innerHTML",
            "https://x/app.js",
        )
        .with_confidence_score(73);
        assert_eq!(a.dedup_key(), b.dedup_key(), "wording differs, flow same");
        a.merge_from(b);
        assert_eq!(a.occurrences, 2);

        let other_sink = mk("DOM XSS: location.hash -> eval", "https://x/app.js");
        let other_source = mk(
            "DOM XSS: location.search -> el.innerHTML",
            "https://x/app.js",
        );
        let other_page = mk(
            "DOM XSS: location.hash -> el.innerHTML",
            "https://x/other.js",
        );
        for distinct in [other_sink, other_source, other_page] {
            assert_ne!(a.dedup_key(), distinct.dedup_key());
        }

        let mut dynamic = mk(
            "DOM XSS (dynamic confirmed): fragment canary -> el.innerHTML",
            "https://x/app.js",
        )
        .with_confidence_score(98);
        dynamic.status = FindingStatus::Confirmed;
        dynamic.detectors.push("dom-invader-lite".into());
        assert_eq!(a.dedup_key(), dynamic.dedup_key());
        a.merge_from(dynamic);
        assert_eq!(a.status, FindingStatus::Confirmed);
        assert_eq!(a.confidence, Confidence::High);
        assert_eq!(a.confidence_score, Some(98));
        assert_eq!(a.occurrences, 3);
    }

    /// TECH-11: legacy reports without score/occurrences still read,
    /// and a singleton serializes without the new fields.
    #[test]
    fn legacy_finding_json_reads_without_score_fields() {
        let sid = SessionId::new();
        let finding = Finding::new(
            sid,
            FindingKind::Config,
            None,
            "DOM XSS: location.hash -> el.innerHTML",
            Confidence::Medium,
            Provenance::new(Source::JsAst, Some("https://x/app.js".into())),
        );
        let json = serde_json::to_string(&finding).unwrap();
        assert!(!json.contains("confidence_score"), "{json}");
        assert!(!json.contains("occurrences"), "{json}");
        let back: Finding = serde_json::from_str(&json).unwrap();
        assert_eq!(back.confidence_score, None);
        assert_eq!(back.occurrences, 1);
        assert_eq!(back.effective_confidence_score(), 55);
        let scored = finding.with_confidence_score(73);
        let json = serde_json::to_string(&scored).unwrap();
        assert!(json.contains("\"confidence_score\":73"), "{json}");
        let back: Finding = serde_json::from_str(&json).unwrap();
        assert_eq!(back.confidence_score, Some(73));
    }
