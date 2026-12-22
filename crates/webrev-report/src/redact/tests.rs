use super::*;
use webrev_core::{
    Confidence, EvidenceVerdict, Method, Mission, ResponseObservation, Scope, Source,
};

const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJDQU5BUlkxMjM0In0.c2lnbmF0dXJlQ0FOQVJZMTIz";
const TOKEN: &str = "Zk3Jq9XvT2bLm8Rw4NpYs7Ad";
const PLAINTEXT: &str = "AKIAQ7ZXC9VB2NM4LK8P";

fn finding(mission: &Mission, kind: FindingKind, url: Option<&str>, value: &str) -> Finding {
    Finding::new(
        mission.id,
        kind,
        url.map(str::to_owned),
        value,
        Confidence::High,
        Provenance::new(Source::JsAst, url.map(str::to_owned)),
    )
}

fn report() -> SessionReport {
    let mission = Mission::new(
        format!("run https://ops:hunter2pass@t.test/?tok={TOKEN}"),
        Scope::new(vec!["t.test".into()], vec![]),
        vec![format!("https://t.test/app?access_token={JWT}")],
    );
    let mut secret = finding(
        &mission,
        FindingKind::Secret,
        Some(&format!("https://t.test/app.js?v={TOKEN}")),
        "fp:0123456789abcdef",
    );
    secret.plaintext = Some(PLAINTEXT.to_owned());
    let frame = finding(
        &mission,
        FindingKind::WebSocketFrame,
        Some("wss://t.test/socket"),
        &format!("{{\"auth\":\"Bearer {JWT}\"}}"),
    );
    let mut vuln = finding(
        &mission,
        FindingKind::Vulnerability,
        Some(&format!("https://t.test/reset/{JWT}")),
        "reflected parameter",
    );
    vuln.justification = format!("replayed https://t.test/cb?tok={TOKEN} and got 200");
    vuln.evidence = Some(Box::new(ProbeEvidence {
        check: "reflection".into(),
        parameter: Some("q".into()),
        verdict: EvidenceVerdict::Observed,
        observations: vec![ResponseObservation {
            role: "probe".into(),
            method: "GET".into(),
            url: format!("https://t.test/search?q=x&session={TOKEN}"),
            status: 200,
            authenticated: false,
            content_type: "text/html".into(),
            body_bytes: 40,
            excerpt: format!("{{\"api_key\":\"{TOKEN}\",\"name\":\"ok\"}}"),
            body: String::new(),
            body_truncated: false,
        }],
        limitation: String::new(),
        diff: Vec::new(),
    }));
    let endpoints = vec![
        Endpoint::new(
            format!("https://t.test/api/users?id=7&token={TOKEN}"),
            Method::Get,
            Source::JsAst,
        ),
        Endpoint::new("https://t.test/api/health", Method::Get, Source::JsAst),
    ];
    SessionReport::build(mission, vec![secret, frame, vuln], endpoints)
}

#[test]
fn masks_every_credential_outside_secret_plaintext() {
    let masked = serde_json::to_string(&report().redacted()).unwrap();
    for leaked in [JWT, TOKEN, "hunter2pass"] {
        assert!(!masked.contains(leaked), "{leaked} survived in {masked}");
    }
    assert!(masked.contains("[REDACTED]"));
    assert!(masked.contains("\"redacted\":true"));
}

#[test]
fn keeps_secret_plaintext_and_fingerprint() {
    let masked = report().redacted();
    let secret = &masked.findings[0];
    assert_eq!(secret.plaintext.as_deref(), Some(PLAINTEXT));
    assert_eq!(secret.value, "fp:0123456789abcdef");
}

#[test]
fn leaves_ordinary_data_intact() {
    let masked = report().redacted();
    assert_eq!(masked.endpoints[1].url, "https://t.test/api/health");
    assert!(masked.endpoints[0]
        .url
        .starts_with("https://t.test/api/users?id=7&token="));
    let vuln = &masked.findings[2];
    assert_eq!(vuln.value, "reflected parameter");
    let evidence = vuln.evidence.as_ref().unwrap();
    assert_eq!(evidence.check, "reflection");
    assert_eq!(evidence.parameter.as_deref(), Some("q"));
    let observation = &evidence.observations[0];
    assert!(observation
        .url
        .starts_with("https://t.test/search?q=x&session="));
    assert_eq!(observation.status, 200);
    assert!(observation.excerpt.contains("\"name\":\"ok\""));
    assert_eq!(masked.summary, report().summary);
}

#[test]
fn object_identifiers_stay_readable_next_to_masked_credentials() {
    let id = "550e8400-e29b-41d4-a716-446655440001";
    let mission = Mission::new("demo", Scope::new(vec!["t.test".into()], vec![]), vec![]);
    let url = format!("https://t.test/api/orders/{id}?author_id={id}&token={TOKEN}");
    let mut idor = finding(
        &mission,
        FindingKind::Idor,
        Some(&url),
        &format!("cross-account object access signal on /api/orders/{id}"),
    );
    idor.evidence = Some(Box::new(ProbeEvidence {
        check: "cross_account_bola".into(),
        parameter: None,
        verdict: EvidenceVerdict::Signal,
        observations: vec![ResponseObservation {
            role: "B reads A object".into(),
            method: "GET".into(),
            url: url.clone(),
            status: 200,
            authenticated: true,
            content_type: "application/json".into(),
            body_bytes: 40,
            excerpt: "sha256=9f86d081884c7d659a2feaa0c55ad0159f86d081884c7d659a2feaa0c55ad015"
                .into(),
            body: format!("{{\"id\":\"{id}\",\"email\":\"a@t.test\",\"api_key\":\"{TOKEN}\"}}"),
            body_truncated: false,
        }],
        limitation: String::new(),
        diff: vec![format!("api_key: {TOKEN} ≠ other"), format!("id: {id} ≠ x")],
    }));
    let endpoint = Endpoint::new(url, Method::Get, Source::Browser);
    let masked = SessionReport::build(mission, vec![idor], vec![endpoint]).redacted();
    let body = serde_json::to_string(&masked).unwrap();
    assert!(!body.contains(TOKEN), "{body}");
    let idor = &masked.findings[0];
    let observation = &idor.evidence.as_ref().unwrap().observations[0];
    for readable in [
        idor.url.as_deref().unwrap(),
        observation.url.as_str(),
        masked.endpoints[0].url.as_str(),
    ] {
        assert!(
            readable.contains(&format!("/api/orders/{id}?author_id={id}&token=[REDACTED]")),
            "{readable}"
        );
    }
    assert!(idor.value.ends_with(id), "{}", idor.value);
    assert!(observation.excerpt.starts_with("sha256=9f86d081"));
    // The proof body and the A/B diff keep the object, hide the credential.
    let evidence = idor.evidence.as_ref().unwrap();
    assert!(observation.body.contains(id), "{}", observation.body);
    assert!(observation.body.contains("a@t.test"));
    assert!(evidence.diff.iter().all(|line| !line.contains(TOKEN)));
    assert!(evidence.diff[1].contains(id), "{:?}", evidence.diff);
}

#[test]
fn a_diff_line_masks_both_sides_of_a_credential_field() {
    let mission = Mission::new("demo", Scope::new(vec!["t.test".into()], vec![]), vec![]);
    let mut idor = finding(&mission, FindingKind::Idor, Some("https://t.test/o/1"), "x");
    idor.evidence = Some(Box::new(ProbeEvidence {
        check: "cross_account_bola".into(),
        parameter: None,
        verdict: EvidenceVerdict::Signal,
        observations: Vec::new(),
        limitation: String::new(),
        diff: vec![
            format!(r#"api_key: "{TOKEN}" ≠ "Hd3Ws6YuN1eCq5JtV9aG""#),
            format!(r#"profile.password[0]: "{PLAINTEXT}" ≠ "other-secret-1""#),
            r#"note: "alpha" ≠ "bravo""#.to_owned(),
            "B reads A's object: body byte-identical to A's own response (60 bytes)".to_owned(),
        ],
    }));
    let masked = SessionReport::build(mission, vec![idor], Vec::new()).redacted();
    let diff = &masked.findings[0].evidence.as_ref().unwrap().diff;
    let all = diff.join("\n");
    for leaked in [TOKEN, "Hd3Ws6YuN1eCq5JtV9aG", PLAINTEXT, "other-secret-1"] {
        assert!(!all.contains(leaked), "{leaked} survived in {all}");
    }
    assert_eq!(diff[0], "api_key: \"[REDACTED]\" ≠ \"[REDACTED]\"");
    assert_eq!(diff[2], r#"note: "alpha" ≠ "bravo""#);
    assert_eq!(
        diff[3],
        "B reads A's object: body byte-identical to A's own response (60 bytes)"
    );
}

#[test]
fn plain_text_fields_are_not_altered() {
    let mission = Mission::new("demo", Scope::new(vec!["t.test".into()], vec![]), vec![]);
    let values = [
        "GET /api/v2/orders/12345",
        "React 18.2.0",
        "application/json",
        "src/components/Auth/Login.tsx",
        "getUserProfileData",
        "https://t.test/a@b?page=2&q=hi#top",
    ];
    let findings = values
        .iter()
        .map(|v| finding(&mission, FindingKind::Config, None, v))
        .collect();
    let masked = SessionReport::build(mission, findings, vec![]).redacted();
    for (finding, expected) in masked.findings.iter().zip(values) {
        assert_eq!(finding.value, expected);
    }
}

fn masked_value(kind: FindingKind, value: &str) -> String {
    let mission = Mission::new("demo", Scope::new(vec!["t.test".into()], vec![]), vec![]);
    let finding = finding(&mission, kind, None, value);
    let report = SessionReport::build(mission, vec![finding], vec![]);
    report.redacted().findings.remove(0).value
}

#[test]
fn json_values_stay_parseable_and_lose_only_the_credential() {
    let coverage = format!(
        r#"{{"complete":false,"refused_requests":[{{"method":"POST","url":"https://t.test/x?token={TOKEN}","reason":"MethodRestricted"}}]}}"#
    );
    let masked = masked_value(FindingKind::ScanCoverage, &coverage);
    let doc: serde_json::Value = serde_json::from_str(&masked).expect("still JSON");
    assert!(!masked.contains(TOKEN));
    assert_eq!(doc["complete"], false);
    assert_eq!(doc["refused_requests"][0]["reason"], "MethodRestricted");
    assert_eq!(doc["refused_requests"][0]["method"], "POST");

    let frame = masked_value(
        FindingKind::WebSocketFrame,
        r#"{"password":"hunter2pass","user":"ada"}"#,
    );
    let doc: serde_json::Value = serde_json::from_str(&frame).unwrap();
    assert_eq!(doc["password"], "[REDACTED]");
    assert_eq!(doc["user"], "ada");
}

#[test]
fn untouched_json_is_kept_byte_for_byte() {
    let original = r#"{ "z": 1,  "a": ["x", "y"], "name": "ok" }"#;
    assert_eq!(masked_value(FindingKind::Config, original), original);
}

#[test]
fn urls_inside_prose_are_masked_without_eating_the_sentence() {
    let masked = masked_value(
        FindingKind::Vulnerability,
        &format!(
            "fetched (https://t.test/cb?code=xyz&tok={TOKEN}) then \"https://t.test/ok\" worked"
        ),
    );
    assert!(!masked.contains(TOKEN));
    assert!(
        masked.ends_with(") then \"https://t.test/ok\" worked"),
        "{masked}"
    );
}

#[test]
fn render_masks_every_format_unless_told_not_to() {
    use crate::{RenderOptions, ReportFormat};
    let formats = [
        ReportFormat::Text,
        ReportFormat::Json,
        ReportFormat::Jsonl,
        ReportFormat::Urls,
        ReportFormat::Csv,
        ReportFormat::OpenApi,
        ReportFormat::Dot,
        ReportFormat::GraphMl,
    ];
    let report = report();
    for format in formats {
        let opts = RenderOptions {
            format,
            ..RenderOptions::default()
        };
        assert!(!opts.redact, "the exported report is raw by default");
        let raw = report.render(opts).unwrap();
        assert!(
            [JWT, TOKEN].iter().any(|s| raw.contains(s)),
            "{format:?} should keep credentials by default"
        );
        let masked = report
            .render(RenderOptions {
                redact: true,
                ..opts
            })
            .unwrap();
        for leaked in [JWT, TOKEN, "hunter2pass"] {
            assert!(!masked.contains(leaked), "{format:?} leaked {leaked}");
        }
    }
}

#[test]
fn relative_urls_in_values_are_masked_like_the_url_field() {
    let mission = Mission::new("demo", Scope::new(vec!["t.test".into()], vec![]), vec![]);
    let finding = finding(
        &mission,
        FindingKind::Endpoint,
        Some("/api/users/123?token=abc"),
        "UNKNOWN /api/users/123?token=abc",
    );
    let masked = SessionReport::build(mission, vec![finding], vec![]).redacted();
    let f = &masked.findings[0];
    assert_eq!(f.url.as_deref(), Some("/api/users/123?token=[REDACTED]"));
    assert_eq!(f.value, "UNKNOWN /api/users/123?token=[REDACTED]");
    // Quoted in prose, and the ordinary parts stay readable.
    let text = Masker::new().text(r#"saw "/a/b?page=2&access_token=xy" here"#);
    assert_eq!(text, r#"saw "/a/b?page=2&access_token=[REDACTED]" here"#);
}

#[test]
fn redaction_is_idempotent() {
    let once = report().redacted();
    let twice = once.redacted();
    assert_eq!(
        serde_json::to_string(&once).unwrap(),
        serde_json::to_string(&twice).unwrap()
    );
}

#[test]
fn masks_basic_pem_and_numeric_password_canaries() {
    let mission = Mission::new("demo", Scope::new(vec!["t.test".into()], vec![]), vec![]);
    let body = finding(
        &mission,
        FindingKind::Vulnerability,
        Some("https://t.test/api/orders/550e8400-e29b-41d4-a716-446655440000"),
        "Authorization: Basic dXNlcjpwYXNzd29yZA==\n\
         -----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgcanarypemmaterial\n-----END PRIVATE KEY-----",
    );
    let json = finding(
        &mission,
        FindingKind::Vulnerability,
        None,
        r#"{"password": 123456, "token_count": 42, "order_id": 550}"#,
    );
    let masked = SessionReport::build(mission, vec![body, json], vec![]).redacted();
    let text = serde_json::to_string(&masked).unwrap();
    for leaked in ["dXNlcjpwYXNzd29yZA==", "canarypemmaterial", "123456"] {
        assert!(!text.contains(leaked), "leaked {leaked}: {text}");
    }
    // Business identifiers and counters survive.
    assert!(
        text.contains("550e8400-e29b-41d4-a716-446655440000"),
        "{text}"
    );
    assert!(text.contains("token_count"), "{text}");
    assert!(
        masked.findings[1].value.contains("42"),
        "{}",
        masked.findings[1].value
    );
}

#[test]
fn masks_secret_evidence_and_auxiliary_string_fields() {
    let mission = Mission::new(
        "demo",
        Scope::new(vec![format!("t.test?token={TOKEN}")], vec![]),
        vec![],
    );
    let mut secret = finding(
        &mission,
        FindingKind::Secret,
        Some("https://t.test/app.js"),
        "fp:0123456789abcdef",
    );
    secret.plaintext = Some(PLAINTEXT.to_owned());
    secret.detectors.push(format!("detector-{TOKEN}"));
    secret.evidence = Some(Box::new(ProbeEvidence {
        check: format!("check-{TOKEN}"),
        parameter: None,
        verdict: EvidenceVerdict::Observed,
        observations: vec![ResponseObservation {
            role: format!("role-{TOKEN}"),
            method: "GET".into(),
            url: "https://t.test/".into(),
            status: 200,
            authenticated: false,
            content_type: format!("text/plain; token={TOKEN}"),
            body_bytes: 0,
            excerpt: format!("token={TOKEN}"),
            body: String::new(),
            body_truncated: false,
        }],
        limitation: String::new(),
        diff: Vec::new(),
    }));
    let other = finding(
        &mission,
        FindingKind::Other(format!("kind-{TOKEN}")),
        None,
        "x",
    );
    let masked = SessionReport::build(mission, vec![secret, other], vec![]).redacted();
    let text = serde_json::to_string(&masked).unwrap();
    assert!(!text.contains(TOKEN), "{text}");
    assert!(text.contains(PLAINTEXT), "secret plaintext is kept: {text}");
}
