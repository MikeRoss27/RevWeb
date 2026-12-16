use super::*;
use webrev_core::SessionId;

fn detect(url: Option<&str>, body: &str) -> Vec<String> {
    let input = ExtractInput::new(
        SessionId::new(),
        url.map(str::to_owned),
        ContentKind::Html,
        body,
    );
    TechExtractor::new()
        .extract(&input)
        .into_iter()
        .map(|f| f.value)
        .collect()
}

#[test]
fn patterns_compile() {
    let _ = TechExtractor::new();
}

#[test]
fn detects_meta_generator_either_attribute_order() {
    let a = detect(None, r#"<meta name="generator" content="WordPress 6.4">"#);
    assert!(
        a.iter().any(|v| v == "WordPress 6.4 (generator)"),
        "got: {a:?}"
    );

    let b = detect(None, r#"<meta content="Hugo 0.120" name="generator">"#);
    assert!(
        b.iter().any(|v| v == "Hugo 0.120 (generator)"),
        "got: {b:?}"
    );
}

#[test]
fn detects_new_framework_and_backend_signatures() {
    let values = detect(
        Some("https://app.example/"),
        r#"<script src="/_astro/client.js"></script>
           <div x-data="{}"></div>"#,
    );
    assert!(
        values.iter().any(|v| v.starts_with("Astro")),
        "got: {values:?}"
    );
    assert!(
        values.iter().any(|v| v.starts_with("Alpine.js")),
        "got: {values:?}"
    );

    let input = ExtractInput::new(
        SessionId::new(),
        Some("https://x/".into()),
        ContentKind::Html,
        "",
    )
    .with_headers(vec![("Server".into(), "Werkzeug/2.3.0".into())]);
    let backend: Vec<String> = TechExtractor::new()
        .extract(&input)
        .into_iter()
        .map(|f| f.value)
        .collect();
    assert!(
        backend.iter().any(|v| v.starts_with("Flask")),
        "got: {backend:?}"
    );
}

#[test]
fn detects_framework_and_baas() {
    let values = detect(
        Some("https://app.example/"),
        r#"<div id="__next"></div><script>window.__NEXT_DATA__={};
           const c = createClient("https://xyz.supabase.co", KEY);</script>"#,
    );
    assert!(values.iter().any(|v| v.starts_with("Next.js")));
    assert!(values.iter().any(|v| v.starts_with("Supabase")));
}

#[test]
fn detects_from_url_host() {
    let values = detect(Some("https://abc.firebaseio.com/data.json"), "");
    assert!(values.iter().any(|v| v.starts_with("Firebase")));
}

#[test]
fn no_false_positive_on_plain_text() {
    assert_eq!(
        detect(None, "just some ordinary text content"),
        Vec::<String>::new()
    );
}

#[test]
fn no_false_positive_from_mentioning_edge_vendor_names() {
    // A page that merely *mentions* these vendors (blog post, a
    // cookie-consent banner naming Cloudflare, an S3-hosted image url)
    // must not mis-fingerprint the stack.
    let values = detect(
        Some("https://blog.example/post"),
        "This site uses Cloudflare and is served from an nginx box behind \
         Akamai and Fastly, with assets on https://cdn.example.s3.amazonaws.com/img.png.",
    );
    assert!(values.is_empty(), "got: {values:?}");
}

#[test]
fn detects_backend_from_headers() {
    let input = ExtractInput::new(
        SessionId::new(),
        Some("https://x/".into()),
        ContentKind::Html,
        "",
    )
    .with_headers(vec![
        ("Server".into(), "nginx/1.25".into()),
        ("X-Powered-By".into(), "Express".into()),
    ]);
    let values: Vec<String> = TechExtractor::new()
        .extract(&input)
        .into_iter()
        .map(|f| f.value)
        .collect();
    assert!(values.iter().any(|v| v.starts_with("nginx")));
    assert!(values.iter().any(|v| v.starts_with("Express")));
}

#[test]
fn detects_gateway_from_specific_headers() {
    let input = ExtractInput::new(
        SessionId::new(),
        Some("https://api.example.test/".into()),
        ContentKind::Html,
        "",
    )
    .with_headers(vec![
        ("X-Amzn-Apigateway-Api-Id".into(), "abc123".into()),
        ("X-Envoy-Upstream-Service-Time".into(), "12".into()),
    ]);
    let values: Vec<String> = TechExtractor::new()
        .extract(&input)
        .into_iter()
        .map(|finding| finding.value)
        .collect();
    assert!(values.contains(&"AWS API Gateway (gateway)".into()));
    assert!(values.contains(&"Envoy (gateway)".into()));
}

fn detect_full(url: Option<&str>, body: &str, headers: Vec<(String, String)>) -> Vec<Finding> {
    let input = ExtractInput::new(
        SessionId::new(),
        url.map(str::to_owned),
        ContentKind::Html,
        body,
    )
    .with_headers(headers);
    TechExtractor::new().extract(&input)
}

#[test]
fn weak_bare_word_mention_is_not_high_confidence() {
    // A bare coined word in prose is a lead, not proof.
    let findings = detect_full(None, "we migrated away from supabase last year", vec![]);
    let supabase = findings
        .iter()
        .find(|f| f.value.starts_with("Supabase"))
        .expect("still detected");
    assert_eq!(supabase.confidence, Confidence::Low);

    // The structural domain marker is High.
    let findings = detect_full(
        None,
        "const c = createClient('https://xyz.supabase.co', k)",
        vec![],
    );
    let supabase = findings
        .iter()
        .find(|f| f.value.starts_with("Supabase"))
        .expect("detected");
    assert_eq!(supabase.confidence, Confidence::High);
}

#[test]
fn version_is_extracted_when_the_marker_carries_one() {
    let findings = detect_full(
        None,
        r#"<script src="/jquery-3.7.1.min.js"></script><app ng-version="17.3.0"></app>"#,
        vec![("Server".into(), "nginx/1.25.4".into())],
    );
    let values: Vec<&str> = findings.iter().map(|f| f.value.as_str()).collect();
    assert!(
        values.iter().any(|v| v.starts_with("jQuery 3.7.1")),
        "got: {values:?}"
    );
    assert!(
        values.iter().any(|v| v.starts_with("Angular 17.3.0")),
        "got: {values:?}"
    );
    assert!(
        values.iter().any(|v| v.starts_with("nginx 1.25.4")),
        "got: {values:?}"
    );
    // No dotted number after the marker -> no invented version.
    let findings = detect_full(Some("https://api.example/graphql"), "{}", vec![]);
    assert!(
        findings
            .iter()
            .all(|f| !f.value.chars().any(|c| c.is_ascii_digit())),
        "got: {:?}",
        findings.iter().map(|f| &f.value).collect::<Vec<_>>()
    );
}
