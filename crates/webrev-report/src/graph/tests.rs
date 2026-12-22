use super::*;
use crate::{ReportFormat, ScopeFilter};
use webrev_core::{Confidence, EndpointScope, Mission, Provenance, Scope, Severity};

fn opts(format: ReportFormat) -> RenderOptions {
    RenderOptions {
        format,
        scope: ScopeFilter::Internal,
        min_confidence: Confidence::Low,
        min_severity: Severity::Info,
        redact: false,
    }
}

fn sample() -> SessionReport {
    let mission = Mission::new("graph", Scope::new(vec!["x.test".into()], vec![]), vec![]);
    let sid = mission.id;
    let script = "https://x.test/app.js";
    let endpoint = Finding::new(
        sid,
        FindingKind::Endpoint,
        Some("/api/search?q=1".into()),
        "GET /api/search?q=1",
        Confidence::High,
        Provenance::new(Source::JsAst, Some(script.into())),
    );
    let parameter = Finding::new(
        sid,
        FindingKind::Parameter,
        None,
        "bodyKey",
        Confidence::Low,
        Provenance::new(Source::JsRegex, Some(script.into())),
    );
    let external = Endpoint::new("https://other.test/api", Method::Get, Source::Html)
        .with_scope(EndpointScope::External);
    SessionReport::build(
        mission,
        vec![endpoint, parameter],
        vec![
            Endpoint::new("https://x.test/api/search", Method::Get, Source::JsAst),
            external,
        ],
    )
}

#[test]
fn only_observed_relations_are_exported() {
    let graph = sample().relation_graph(opts(ReportFormat::Dot));
    let ep = "endpoint:GET https://x.test/api/search".to_owned();
    let component = "component:https://x.test/app.js".to_owned();
    let query = "parameter:q".to_owned();
    let body = "parameter:bodyKey".to_owned();
    assert!(graph
        .edges()
        .contains(&(component.clone(), ep.clone(), "reveals")));
    assert!(graph.edges.contains(&(ep.clone(), query, "has_parameter")));
    assert!(graph
        .edges
        .contains(&(component, body.clone(), "mentions_parameter")));
    assert!(!graph
        .edges
        .iter()
        .any(|(from, to, _)| from == &ep && to == &body));
    assert!(!graph
        .nodes()
        .contains_key("endpoint:GET https://other.test/api"));
    assert_eq!(
        graph.nodes()[&ep].confidence,
        Some(EndpointConfidence::Static)
    );
}

#[test]
fn relation_graph_redacts_keys_and_labels_without_dropping_provenance() {
    let mut report = sample();
    let token = "fixture-graph-credential";
    let uri = format!("https://x.test/app.js?token={token}");
    let page = format!("https://x.test/?token={token}");
    report.findings.push(Finding::new(
        report.mission.id,
        FindingKind::Script,
        Some(uri.clone()),
        uri,
        Confidence::High,
        Provenance::new(Source::Html, Some(page)),
    ));

    let graph = report.relation_graph(RenderOptions {
        redact: true,
        ..opts(ReportFormat::Dot)
    });
    assert!(graph
        .nodes()
        .iter()
        .all(|(id, node)| !id.contains(token) && !node.label.contains(token)));
    let (page, resource, _) = graph
        .edges()
        .iter()
        .find(|(_, _, relation)| *relation == "loads")
        .unwrap();
    assert_eq!(graph.nodes()[page].kind, "document");
    assert_eq!(graph.nodes()[resource].kind, "script");
    assert!(!format!("{:?}", report.relation_graph(opts(ReportFormat::Dot))).contains(token));
}

#[test]
fn exports_escape_labels_and_are_deterministic() {
    let mut report = sample();
    report.findings.push(Finding::new(
        report.mission.id,
        FindingKind::Parameter,
        None,
        "x<&\"",
        Confidence::Low,
        Provenance::new(Source::JsRegex, Some("https://x.test/app.js".into())),
    ));
    let dot = report.render(opts(ReportFormat::Dot)).unwrap();
    assert!(dot.contains("x<&\\\""));
    assert_eq!(dot, report.render(opts(ReportFormat::Dot)).unwrap());
    let graphml = report.render(opts(ReportFormat::GraphMl)).unwrap();
    assert!(graphml.contains("x&lt;&amp;&quot;"));
    assert!(graphml.contains("edgedefault=\"directed\""));
    assert_eq!(graphml, report.render(opts(ReportFormat::GraphMl)).unwrap());
}

#[test]
fn structural_crawl_relations_are_exported() {
    let mission = Mission::new("graph", Scope::new(vec!["x.test".into()], vec![]), vec![]);
    let sid = mission.id;
    let page = "https://x.test/";
    let script = Finding::new(
        sid,
        FindingKind::Script,
        Some("https://x.test/app.js".into()),
        "https://x.test/app.js",
        Confidence::High,
        Provenance::new(Source::Html, Some(page.into())),
    );
    let link = Finding::new(
        sid,
        FindingKind::Link,
        Some("/about".into()),
        "/about",
        Confidence::Low,
        Provenance::new(Source::Html, Some(page.into())),
    );
    let bare_relative_link = Finding::new(
        sid,
        FindingKind::Link,
        Some("contact".into()),
        "contact",
        Confidence::Low,
        Provenance::new(Source::Html, Some(page.into())),
    );
    let map = Finding::new(
        sid,
        FindingKind::SourceMap,
        Some("/app.js.map".into()),
        "/app.js.map",
        Confidence::High,
        Provenance::new(Source::SourceMap, Some("https://x.test/app.js".into())),
    );
    let report = SessionReport::build(mission, vec![script, link, bare_relative_link, map], vec![]);
    let graph = report.relation_graph(opts(ReportFormat::Dot));

    let doc = component_key(page);
    let app_js = component_key("https://x.test/app.js");
    let about = resource_key("/about");
    let app_js_map = resource_key("/app.js.map");

    assert!(graph
        .edges
        .contains(&(doc.clone(), app_js.clone(), "loads")));
    assert!(graph.edges.contains(&(doc, about, "links_to")));
    assert!(graph.edges.contains(&(app_js, app_js_map, "maps_to")));
    // A bare relative href ("contact") is never guessed at: no edge, no
    // fabricated resource node, since this layer does not re-resolve
    // URLs the crawler already resolved and discarded.
    assert!(!graph.nodes.contains_key(&resource_key("contact")));
    assert_eq!(
        graph
            .edges
            .iter()
            .filter(|(_, _, rel)| *rel == "links_to")
            .count(),
        1
    );
}

#[test]
fn relation_graph_truncates_rather_than_growing_unbounded() {
    let mission = Mission::new("graph", Scope::new(vec!["x.test".into()], vec![]), vec![]);
    let sid = mission.id;
    let findings: Vec<Finding> = (0..MAX_GRAPH_NODES + 10)
        .map(|i| {
            Finding::new(
                sid,
                FindingKind::Parameter,
                None,
                format!("param{i}"),
                Confidence::Low,
                Provenance::new(Source::JsRegex, Some("https://x.test/app.js".into())),
            )
        })
        .collect();
    let report = SessionReport::build(mission, findings, vec![]);
    let graph = report.relation_graph(opts(ReportFormat::Dot));
    assert!(graph.is_truncated());
    assert!(graph.nodes().len() <= MAX_GRAPH_NODES);

    let dot = report.render(opts(ReportFormat::Dot)).unwrap();
    assert!(dot.contains("truncated: true"));
    let graphml = report.render(opts(ReportFormat::GraphMl)).unwrap();
    assert!(graphml.contains("<data key=\"truncated\">true</data>"));
}

#[test]
fn component_kind_is_classified_by_extension() {
    assert_eq!(component_kind("https://x.test/app.js"), "script");
    assert_eq!(component_kind("https://x.test/app.mjs?v=2"), "script");
    assert_eq!(component_kind("https://x.test/style.css"), "stylesheet");
    assert_eq!(component_kind("https://x.test/app.js.map"), "sourcemap");
    assert_eq!(component_kind("https://x.test/"), "document");
    assert_eq!(component_kind("https://x.test/about"), "document");
}

#[test]
fn technology_links_directly_to_its_location_only() {
    let mission = Mission::new("graph", Scope::new(vec!["x.test".into()], vec![]), vec![]);
    let sid = mission.id;
    let page = "https://x.test/";
    let tech = Finding::new(
        sid,
        FindingKind::Technology,
        None,
        "React (frontend)",
        Confidence::High,
        Provenance::new(Source::Html, Some(page.into())),
    );
    let endpoint = Finding::new(
        sid,
        FindingKind::Endpoint,
        Some("/api/search".into()),
        "GET /api/search",
        Confidence::High,
        Provenance::new(Source::JsAst, Some(page.into())),
    );
    let report = SessionReport::build(
        mission,
        vec![tech, endpoint],
        vec![Endpoint::new(
            "https://x.test/api/search",
            Method::Get,
            Source::JsAst,
        )],
    );
    let graph = report.relation_graph(opts(ReportFormat::Dot));
    let doc = component_key(page);
    let framework = framework_key("React (frontend)");
    let ep = "endpoint:GET https://x.test/api/search".to_owned();
    assert_eq!(graph.nodes[&doc].kind, "document");
    assert_eq!(graph.nodes[&framework].kind, "framework");
    assert!(graph
        .edges
        .contains(&(doc.clone(), framework.clone(), "detected_on")));
    // No transitivity: the technology is never chained onward to an
    // endpoint the same location also reveals.
    assert!(!graph
        .edges
        .iter()
        .any(|(from, to, _)| from == &framework && to == &ep));
    assert!(!graph
        .edges
        .iter()
        .any(|(from, to, _)| from == &ep && to == &framework));
}

fn browser_observation(mission: &Mission, url: &str, page: &str) -> Finding {
    let endpoint = Endpoint::new(url, Method::Get, Source::Browser);
    let mut finding = Finding::from_endpoint(mission.id, &endpoint, Confidence::High);
    finding.add_provenance(Provenance::new(Source::Browser, Some(page.to_owned())));
    finding
}

#[test]
fn browser_edges_reuse_exact_http_and_websocket_endpoints() {
    let mut report = sample();
    let page = "https://x.test/a/document";
    let http = "https://x.test/api/search?q=1";
    let ws = "wss://x.test/listen?channel=main";
    let mut request = browser_observation(&report.mission, http, page);
    request.provenance = Provenance::new(Source::Browser, Some("click: Load more".to_owned()));
    report
        .findings
        .extend([request, browser_observation(&report.mission, ws, page)]);
    report.endpoints.extend([
        Endpoint::new(http, Method::Get, Source::Browser),
        Endpoint::new(ws, Method::Get, Source::Browser),
    ]);
    report.findings.push(Finding::new(
        report.mission.id,
        FindingKind::Script,
        Some("https://x.test/app.js".into()),
        "https://x.test/app.js",
        Confidence::High,
        Provenance::new(Source::Html, Some(page.to_owned())),
    ));

    let frame_only = "https://x.test/frame-only";
    let mut frame = Finding::new(
        report.mission.id,
        FindingKind::WebSocketFrame,
        None,
        "must-stay-out-of-the-graph",
        Confidence::High,
        Provenance::new(Source::Browser, Some(format!("received {ws}"))),
    );
    frame.add_provenance(Provenance::new(
        Source::Browser,
        Some(frame_only.to_owned()),
    ));
    report.findings.push(frame);

    let graph = report.relation_graph(opts(ReportFormat::Dot));
    let page_key = component_key(page);
    let http_key = endpoint_key_for(Method::Get, http);
    assert_eq!(graph.nodes()[&page_key].kind, "document");
    assert_eq!(
        graph.nodes()[&http_key].confidence,
        Some(EndpointConfidence::Observed)
    );
    assert!(graph
        .edges()
        .contains(&(page_key.clone(), http_key, "requests")));
    assert!(graph.edges().contains(&(
        page_key.clone(),
        component_key("https://x.test/app.js"),
        "loads",
    )));
    assert!(graph.edges().contains(&(
        page_key.clone(),
        endpoint_key_for(Method::Get, ws),
        "initiates_websocket",
    )));
    assert!(graph.edges().contains(&(
        component_key("https://x.test/app.js"),
        endpoint_key_for(Method::Get, "https://x.test/api/search"),
        "reveals",
    )));
    assert!(!graph
        .edges()
        .iter()
        .any(|(from, _, relation)| from == &page_key && *relation == "reveals"));
    assert!(!graph.nodes().contains_key(&component_key(frame_only)));
    assert!(!report
        .render_dot(opts(ReportFormat::Dot))
        .contains("must-stay-out-of-the-graph"));
}

#[test]
fn browser_edges_require_matching_method_full_url_and_document_evidence() {
    let mission = Mission::new("graph", Scope::default(), vec![]);
    let page = "https://x.test/page";
    let observed = "https://x.test/api/users/19?q=1";
    let external = "https://other.test/api/users/19?q=1";
    let unknown = "https://x.test/unknown";
    let inferred = "https://x.test/inferred";
    let report = SessionReport::build(
        mission.clone(),
        vec![
            browser_observation(&mission, observed, page),
            browser_observation(&mission, external, page),
            browser_observation(&mission, "/relative", page),
            browser_observation(&mission, unknown, "click: Load more"),
            Finding::new(
                mission.id,
                FindingKind::Endpoint,
                Some(inferred.to_owned()),
                format!("UNKNOWN {inferred}"),
                Confidence::High,
                Provenance::new(Source::Browser, Some(page.to_owned())),
            ),
        ],
        vec![
            Endpoint::new(observed, Method::Post, Source::Browser),
            Endpoint::new(
                "https://x.test/api/users/19?q=2",
                Method::Get,
                Source::Browser,
            ),
            Endpoint::new("https://x.test/api/users/{id}", Method::Get, Source::JsAst),
            Endpoint::new(external, Method::Get, Source::Browser)
                .with_scope(EndpointScope::External),
            Endpoint::new("/relative", Method::Get, Source::Browser),
            Endpoint::new(unknown, Method::Get, Source::Browser),
            Endpoint::new(inferred, Method::Unknown, Source::Browser),
        ],
    );
    let graph = report.relation_graph(opts(ReportFormat::Dot));
    assert!(!graph.nodes().contains_key(&component_key(page)));
    assert!(graph.edges().iter().all(|(_, _, relation)| !matches!(
        *relation,
        "requests" | "reveals" | "initiates_websocket"
    )));
}

#[test]
fn masking_keeps_browser_identities_distinct_without_inventing_edges() {
    let mission = Mission::new("graph", Scope::default(), vec![]);
    let first = "https://x.test/request?token=first-fixture-value";
    let second = "https://x.test/request?token=second-fixture-value";
    let missing = "https://x.test/request?token=unmatched-fixture-value";
    let report = SessionReport::build(
        mission.clone(),
        vec![
            browser_observation(
                &mission,
                first,
                "https://x.test/page?token=first-fixture-value",
            ),
            browser_observation(
                &mission,
                second,
                "https://x.test/page?token=second-fixture-value",
            ),
            browser_observation(&mission, missing, "https://x.test/extra"),
        ],
        vec![
            Endpoint::new(first, Method::Get, Source::Browser),
            Endpoint::new(second, Method::Get, Source::Browser),
        ],
    );
    let masked_options = RenderOptions {
        redact: true,
        ..opts(ReportFormat::Dot)
    };
    let graph = report.relation_graph(masked_options);
    let requests: Vec<_> = graph
        .edges()
        .iter()
        .filter(|(_, _, relation)| *relation == "requests")
        .collect();
    let [(page_a, endpoint_a, _), (page_b, endpoint_b, _)] = requests.as_slice() else {
        panic!("expected exactly two requests in the masked graph");
    };
    assert_ne!(page_a, page_b);
    assert_ne!(endpoint_a, endpoint_b);
    assert_eq!(graph.nodes()[page_a].label, graph.nodes()[page_b].label);
    assert_eq!(
        graph.nodes()[endpoint_a].label,
        graph.nodes()[endpoint_b].label
    );
    assert!(graph.nodes().keys().all(|id| id.starts_with("node-")));
    assert!(graph
        .nodes()
        .values()
        .all(|node| !node.label.contains("fixture-value")));
    for format in [ReportFormat::Dot, ReportFormat::GraphMl] {
        let options = RenderOptions {
            format,
            ..masked_options
        };
        let output = report.render(options).unwrap();
        assert_eq!(output.matches("requests").count(), 2);
        assert!(output.contains("[REDACTED]"));
        assert!(!output.contains("fixture-value"));
        assert_eq!(report.render(options).unwrap(), output);
    }
    assert!(report
        .redacted()
        .relation_graph(RenderOptions::default())
        .edges()
        .iter()
        .all(|(_, _, relation)| *relation != "requests"));
}

/// PERF-10: matching is indexed, caps apply during construction. A
/// findings×endpoints product (20k×20k here) must stay structurally
/// bounded; no timing assertion (flaky), the bound itself is the proof
/// the quadratic scan is gone — it would also blow the node cap only
/// after building every candidate list.
#[test]
fn large_graph_stays_bounded_with_indexed_matching() {
    let mission = Mission::new("graph", Scope::new(vec!["x.test".into()], vec![]), vec![]);
    let sid = mission.id;
    let endpoints: Vec<Endpoint> = (0..20_000)
        .map(|i| {
            Endpoint::new(
                format!("https://x.test/api/{i}"),
                Method::Get,
                Source::JsAst,
            )
        })
        .collect();
    let findings: Vec<Finding> = (0..20_000)
        .map(|i| {
            Finding::new(
                sid,
                FindingKind::Endpoint,
                Some(format!("https://x.test/api/{i}?p{i}=1")),
                format!("GET https://x.test/api/{i}"),
                Confidence::High,
                Provenance::new(Source::JsAst, Some("https://x.test/app.js".into())),
            )
        })
        .collect();
    let report = SessionReport::build(mission, findings, endpoints);
    let graph = report.relation_graph(opts(ReportFormat::Dot));
    assert!(graph.nodes().len() <= MAX_GRAPH_NODES);
    assert!(graph.edges().len() <= MAX_GRAPH_EDGES);
    assert!(graph.is_truncated());
}
