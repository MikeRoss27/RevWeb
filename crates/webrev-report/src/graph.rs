//! Evidence-backed relationships between endpoints, source components, and parameters.
//!
//! A parameter found in a script is linked to that script. It is linked to an
//! endpoint only when the parameter finding names the endpoint URL, a probe
//! names both, or the parameter occurs in the endpoint's own query string.
//! Sharing a script alone does not prove that every endpoint uses every key.

use crate::{format::RenderOptions, json::SessionReport, redact::Masker};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::{self, Write};
use webrev_core::{
    normalize_url, Endpoint, EndpointConfidence, Finding, FindingKind, Method, Provenance, Scope,
    Source,
};

/// A report graph node. Endpoint nodes include the recorded scope and evidence tier.
#[derive(Clone)]
pub struct GraphNode {
    pub kind: &'static str,
    pub label: String,
    pub scope: Option<String>,
    pub confidence: Option<EndpointConfidence>,
}

/// Hard bound on the exported relation graph: a session with a very large
/// number of findings must make the graph incomplete rather than unbounded.
/// This is a presentation-layer bound on top of the crawl's own budgets
/// (`max_pages` etc.), not a replacement for them.
const MAX_GRAPH_NODES: usize = 5_000;
const MAX_GRAPH_EDGES: usize = 20_000;

/// Bounded, directed relationships derived from a session report.
#[derive(Clone, Default)]
pub struct RelationGraph {
    nodes: BTreeMap<String, GraphNode>,
    edges: BTreeSet<(String, String, &'static str)>,
    /// Set once a node or edge was dropped for being over a bound above,
    /// rather than for lacking evidence. Rendered as an explicit marker so a
    /// truncated graph is never mistaken for a complete one.
    truncated: bool,
}

impl fmt::Debug for RelationGraph {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelationGraph")
            .field("node_count", &self.nodes.len())
            .field("edge_count", &self.edges.len())
            .field("truncated", &self.truncated)
            .finish()
    }
}

impl RelationGraph {
    /// Nodes keyed by the IDs referenced in [`Self::edges`].
    #[must_use]
    pub fn nodes(&self) -> &BTreeMap<String, GraphNode> {
        &self.nodes
    }

    /// Directed edges as `(source ID, target ID, relation)` triples.
    #[must_use]
    pub fn edges(&self) -> &BTreeSet<(String, String, &'static str)> {
        &self.edges
    }

    /// Whether a node or edge was dropped when the graph reached its size limit.
    #[must_use]
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    fn node(
        &mut self,
        key: String,
        kind: &'static str,
        label: String,
        scope: Option<String>,
        confidence: Option<EndpointConfidence>,
    ) {
        if self.nodes.contains_key(&key) {
            return;
        }
        if self.nodes.len() >= MAX_GRAPH_NODES {
            self.truncated = true;
            return;
        }
        self.nodes.insert(
            key,
            GraphNode {
                kind,
                label,
                scope,
                confidence,
            },
        );
    }

    /// No-ops (rather than panicking at render time) when either endpoint
    /// was dropped by the node cap above, so a capped graph still renders.
    fn edge(&mut self, from: String, to: String, relation: &'static str) {
        if !self.nodes.contains_key(&from) || !self.nodes.contains_key(&to) {
            return;
        }
        if self.edges.len() >= MAX_GRAPH_EDGES {
            self.truncated = true;
            return;
        }
        self.edges.insert((from, to, relation));
    }

    fn masked(self) -> Self {
        let masker = Masker::new();
        let mut ids = BTreeMap::new();
        let nodes = self
            .nodes
            .into_iter()
            .enumerate()
            .map(|(index, (key, mut node))| {
                let id = format!("node-{index:04}");
                ids.insert(key, id.clone());
                node.label = match node.kind {
                    "endpoint" => node.label.split_once(' ').map_or_else(
                        || masker.url(&node.label),
                        |(method, url)| format!("{method} {}", masker.url(url)),
                    ),
                    "framework" => masker.text(&node.label),
                    _ => masker.url(&node.label),
                };
                (id, node)
            })
            .collect();
        let edges = self
            .edges
            .iter()
            .map(|(from, to, relation)| (ids[from].clone(), ids[to].clone(), *relation))
            .collect();
        Self {
            nodes,
            edges,
            truncated: self.truncated,
        }
    }
}

fn endpoint_key(endpoint: &Endpoint) -> String {
    endpoint_key_for(endpoint.method, &endpoint.url)
}

fn endpoint_key_for(method: Method, url: &str) -> String {
    format!("endpoint:{method} {url}")
}

fn component_key(location: &str) -> String {
    format!("component:{location}")
}

/// A `component` node is a location findings carry provenance to, covering
/// both pages and script/stylesheet sources. Classifying it by file
/// extension is a strictly cosmetic refinement of the existing "component"
/// key namespace (so every prior edge/key stays byte-identical) — it does
/// not add or remove any relation.
fn component_kind(location: &str) -> &'static str {
    let path = location.split(['?', '#']).next().unwrap_or(location);
    let ext = path
        .rsplit('.')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    match ext.as_str() {
        "js" | "mjs" | "cjs" => "script",
        "css" => "stylesheet",
        "map" => "sourcemap",
        _ => "document",
    }
}

fn parameter_key(name: &str) -> String {
    format!("parameter:{name}")
}

fn resource_key(target: &str) -> String {
    format!("resource:{target}")
}

fn framework_key(name: &str) -> String {
    format!("framework:{name}")
}

/// A `Script`/`Link`/`SourceMap` finding's reference target, kept only when
/// it is absolute or root-relative. A bare relative reference (`app.js`)
/// would need resolving against the page's base URL to name a real
/// resource, and this report layer never re-resolves URLs the crawler
/// already resolved and then discarded — so it is skipped rather than
/// guessed at, the same honesty tradeoff `source_locations` already makes.
fn target_ref(finding: &Finding) -> Option<&str> {
    let url = finding.url.as_deref()?;
    (url.starts_with("http://") || url.starts_with("https://") || url.starts_with('/'))
        .then_some(url)
}

fn query_names(url: &str) -> impl Iterator<Item = &str> {
    url.split_once('?')
        .map(|(_, query)| query.split('#').next().unwrap_or_default())
        .unwrap_or_default()
        .split('&')
        .filter_map(|part| {
            part.split_once('=')
                .map_or(Some(part), |(name, _)| Some(name))
        })
        .filter(|name| !name.is_empty())
}

fn provenances(finding: &Finding) -> impl Iterator<Item = &Provenance> {
    finding
        .provenances
        .iter()
        .chain(std::iter::once(&finding.provenance))
}

fn source_locations(finding: &Finding) -> BTreeSet<&str> {
    provenances(finding)
        .filter(|p| {
            p.source != Source::Active
                && (p.source != Source::Browser || finding.kind != FindingKind::Endpoint)
        })
        .filter_map(|p| p.location.as_deref())
        .filter(|location| {
            location.starts_with("http://")
                || location.starts_with("https://")
                || location.starts_with('/')
        })
        .collect()
}

fn url_path(url: &str) -> &str {
    let path = url
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once('/').map(|(_, path)| path))
        .unwrap_or(url);
    path.trim_start_matches('/')
}

/// Match an endpoint finding to one stored endpoint. A relative finding URL
/// can match an absolute stored URL only if that path is unique in the report.
fn finding_method(finding: &Finding) -> Method {
    finding
        .value
        .split_whitespace()
        .next()
        .map_or(Method::Unknown, Method::parse)
}

/// Endpoint lookup index (PERF-10): matching used to scan every endpoint
/// for every finding — O(findings × endpoints) with a URL normalization
/// per pair, and the node/edge caps only applied after that product.
/// Exact-URL and path keys are indexed once; a match still requires a
/// unique candidate, exactly as the scan did.
struct EndpointIndex<'a> {
    endpoints: &'a [&'a Endpoint],
    by_url: HashMap<&'a str, Vec<usize>>,
    by_path: HashMap<&'a str, Vec<usize>>,
}

impl<'a> EndpointIndex<'a> {
    fn new(endpoints: &'a [&'a Endpoint]) -> Self {
        let mut by_url: HashMap<&str, Vec<usize>> = HashMap::new();
        let mut by_path: HashMap<&str, Vec<usize>> = HashMap::new();
        for (index, endpoint) in endpoints.iter().enumerate() {
            by_url.entry(endpoint.url.as_str()).or_default().push(index);
            by_path
                .entry(url_path(&endpoint.url))
                .or_default()
                .push(index);
        }
        Self {
            endpoints,
            by_url,
            by_path,
        }
    }

    fn matching(&self, finding: &Finding) -> Option<&'a Endpoint> {
        let url = finding.url.as_deref()?;
        let method = finding_method(finding);
        let normalized = normalize_url(url);
        let mut candidates: Vec<usize> = Vec::new();
        if let Some(indices) = self.by_url.get(normalized.as_str()) {
            candidates.extend(indices);
        }
        if !url.contains("://") {
            if let Some(indices) = self.by_path.get(url_path(&normalized)) {
                for index in indices {
                    if !candidates.contains(index) {
                        candidates.push(*index);
                    }
                }
            }
        }
        candidates
            .retain(|&index| method == Method::Unknown || self.endpoints[index].method == method);
        (candidates.len() == 1).then(|| self.endpoints[candidates[0]])
    }
}

/// Record `relation` from every location a `Script`/`Link`/`SourceMap`
/// finding was found in to its reference target, when that target is a
/// trustworthy node key (see `target_ref`).
fn add_resource_edge(graph: &mut RelationGraph, finding: &Finding, relation: &'static str) {
    let Some(target) = target_ref(finding) else {
        return;
    };
    let (key, kind) = if target.starts_with("http://") || target.starts_with("https://") {
        (component_key(target), component_kind(target))
    } else {
        (resource_key(target), "resource")
    };
    graph.node(key.clone(), kind, target.to_owned(), None, None);
    link_component(graph, finding, &key, relation);
}

/// Record `relation` from every location `finding` carries provenance to,
/// toward an already-keyed node (`to`). Shared by every finding kind whose
/// edge is "this was found at this component", so the component node
/// itself (keying, classification) is created in exactly one place.
fn link_component(graph: &mut RelationGraph, finding: &Finding, to: &str, relation: &'static str) {
    for location in source_locations(finding) {
        let component = component_key(location);
        graph.node(
            component.clone(),
            component_kind(location),
            location.to_owned(),
            None,
            None,
        );
        graph.edge(component, to.to_owned(), relation);
    }
}

/// Browser origins name an observed page and an exact captured endpoint.
/// Preserve the complete URL for matching, including any query string.
fn link_browser_observation(graph: &mut RelationGraph, finding: &Finding, already_masked: bool) {
    let Some(url) = finding.url.as_deref() else {
        return;
    };
    let method = finding_method(finding);
    if method == Method::Unknown || (already_masked && url.contains("[REDACTED]")) {
        return;
    }
    let relation = match url.split_once("://").map(|(scheme, _)| scheme) {
        Some("http" | "https") => "requests",
        Some("ws" | "wss") if method == Method::Get => "initiates_websocket",
        _ => return,
    };
    let endpoint = endpoint_key_for(method, url);
    if !graph.nodes.contains_key(&endpoint) {
        return;
    }
    let pages: BTreeSet<_> = provenances(finding)
        .filter(|proof| proof.source == Source::Browser)
        .filter_map(|proof| proof.location.as_deref())
        .filter(|page| {
            (page.starts_with("http://") || page.starts_with("https://"))
                && Scope::host_of(page).is_some()
                && !(already_masked && page.contains("[REDACTED]"))
        })
        .collect();
    for page in pages {
        let key = component_key(page);
        graph.node(key.clone(), "document", page.to_owned(), None, None);
        graph.edge(key, endpoint.clone(), relation);
    }
}

impl SessionReport {
    /// Derive the report graph with the requested filters and redaction.
    /// `opts.format` has no effect on the graph.
    #[must_use]
    pub fn relation_graph(&self, opts: RenderOptions) -> RelationGraph {
        let graph = self.build_relation_graph(opts);
        if opts.redact {
            return graph.masked();
        }
        graph
    }

    fn build_relation_graph(&self, opts: RenderOptions) -> RelationGraph {
        let endpoints: Vec<_> = self
            .endpoints
            .iter()
            .filter(|e| opts.scope.matches(e.scope))
            .collect();
        let index = EndpointIndex::new(&endpoints);
        let mut graph = RelationGraph::default();
        for endpoint in &endpoints {
            let key = endpoint_key(endpoint);
            graph.node(
                key.clone(),
                "endpoint",
                format!("{} {}", endpoint.method, endpoint.url),
                Some(endpoint.scope.slug().to_owned()),
                Some(endpoint.confidence),
            );
            for name in query_names(&endpoint.url) {
                let parameter = parameter_key(name);
                graph.node(parameter.clone(), "parameter", name.to_owned(), None, None);
                graph.edge(key.clone(), parameter, "has_parameter");
            }
        }

        for finding in self.kept_findings(opts) {
            // Caps apply during construction: once nodes and edges are
            // both full, no later finding can add anything.
            if graph.nodes.len() >= MAX_GRAPH_NODES && graph.edges.len() >= MAX_GRAPH_EDGES {
                graph.truncated = true;
                break;
            }
            match &finding.kind {
                FindingKind::Endpoint => {
                    if let Some(endpoint) = index.matching(finding) {
                        let ep_key = endpoint_key(endpoint);
                        if let Some(url) = finding.url.as_deref() {
                            for name in query_names(url) {
                                let parameter = parameter_key(name);
                                graph.node(
                                    parameter.clone(),
                                    "parameter",
                                    name.to_owned(),
                                    None,
                                    None,
                                );
                                graph.edge(ep_key.clone(), parameter, "has_parameter");
                            }
                        }
                        link_component(&mut graph, finding, &ep_key, "reveals");
                    }
                }
                FindingKind::Parameter => {
                    let name = finding.value.trim();
                    if name.is_empty() {
                        continue;
                    }
                    let parameter = parameter_key(name);
                    graph.node(parameter.clone(), "parameter", name.to_owned(), None, None);
                    link_component(&mut graph, finding, &parameter, "mentions_parameter");
                    if let Some(endpoint) = index.matching(finding) {
                        graph.edge(endpoint_key(endpoint), parameter, "has_parameter");
                    }
                }
                // Direct fact only: a technology detected at a location is
                // linked to that location, never chained onward to an
                // endpoint the same location happens to also reveal — that
                // transitivity was deliberately rejected already (see
                // `docs/roadmap.md`, §4, "Non fait").
                FindingKind::Technology => {
                    let name = finding.value.trim();
                    if name.is_empty() {
                        continue;
                    }
                    let framework = framework_key(name);
                    graph.node(framework.clone(), "framework", name.to_owned(), None, None);
                    link_component(&mut graph, finding, &framework, "detected_on");
                }
                // Structural crawl relations: a page already known to load a
                // script, link to another page, or a script already known
                // to map to a source map. This is a direct reading of
                // provenance webrev already records (`html.rs`/
                // `sourcemaps.rs` extractors), not a second discovery pass —
                // see `docs/asgc-plan.md` ("pas un second système
                // parallèle").
                FindingKind::Script => add_resource_edge(&mut graph, finding, "loads"),
                FindingKind::Link => add_resource_edge(&mut graph, finding, "links_to"),
                FindingKind::SourceMap => add_resource_edge(&mut graph, finding, "maps_to"),
                FindingKind::Vulnerability | FindingKind::Idor => {
                    if let Some(evidence) = &finding.evidence {
                        if let Some(name) = evidence.parameter.as_deref().filter(|s| !s.is_empty())
                        {
                            let parameter = parameter_key(name);
                            graph.node(parameter.clone(), "parameter", name.to_owned(), None, None);
                            if let Some(endpoint) = index.matching(finding) {
                                graph.edge(endpoint_key(endpoint), parameter, "probed_parameter");
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        for finding in self
            .kept_findings(opts)
            .filter(|finding| finding.kind == FindingKind::Endpoint)
        {
            link_browser_observation(&mut graph, finding, self.redacted);
        }
        graph
    }

    /// Render a Graphviz DOT document. Node IDs are generated from sorted keys.
    #[must_use]
    pub fn render_dot(&self, opts: RenderOptions) -> String {
        let graph = self.relation_graph(opts);
        let ids: BTreeMap<_, _> = graph
            .nodes
            .keys()
            .enumerate()
            .map(|(i, key)| (key.as_str(), format!("n{i}")))
            .collect();
        let mut out = String::from("digraph webrev {\n");
        if graph.truncated {
            out.push_str("  // truncated: true (graph exceeded its node/edge bound)\n");
        }
        for (key, node) in &graph.nodes {
            let _ = write!(
                out,
                "  {} [label=\"{}\", kind=\"{}\"",
                ids[key.as_str()],
                dot_escape(&node.label),
                node.kind
            );
            if let Some(scope) = &node.scope {
                let _ = write!(out, ", scope=\"{scope}\"");
            }
            if let Some(confidence) = node.confidence {
                let _ = write!(out, ", confidence={}", confidence.score());
            }
            out.push_str("];\n");
        }
        for (from, to, relation) in &graph.edges {
            let _ = writeln!(
                out,
                "  {} -> {} [label=\"{relation}\"];",
                ids[from.as_str()],
                ids[to.as_str()]
            );
        }
        out.push_str("}\n");
        out
    }

    /// Render `GraphML` with typed node and edge attributes.
    #[must_use]
    pub fn render_graphml(&self, opts: RenderOptions) -> String {
        let graph = self.relation_graph(opts);
        let ids: BTreeMap<_, _> = graph
            .nodes
            .keys()
            .enumerate()
            .map(|(i, key)| (key.as_str(), format!("n{i}")))
            .collect();
        let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<graphml xmlns=\"http://graphml.graphdrawing.org/xmlns\">\n  <key id=\"kind\" for=\"node\" attr.name=\"kind\" attr.type=\"string\"/>\n  <key id=\"label\" for=\"node\" attr.name=\"label\" attr.type=\"string\"/>\n  <key id=\"scope\" for=\"node\" attr.name=\"scope\" attr.type=\"string\"/>\n  <key id=\"confidence\" for=\"node\" attr.name=\"confidence\" attr.type=\"int\"/>\n  <key id=\"relation\" for=\"edge\" attr.name=\"relation\" attr.type=\"string\"/>\n  <key id=\"truncated\" for=\"graph\" attr.name=\"truncated\" attr.type=\"boolean\"/>\n  <graph id=\"webrev\" edgedefault=\"directed\">\n");
        if graph.truncated {
            out.push_str("    <data key=\"truncated\">true</data>\n");
        }
        for (key, node) in &graph.nodes {
            let _ = write!(
                out,
                "    <node id=\"{}\"><data key=\"kind\">{}</data><data key=\"label\">{}</data>",
                ids[key.as_str()],
                node.kind,
                xml_escape(&node.label)
            );
            if let Some(scope) = &node.scope {
                let _ = write!(out, "<data key=\"scope\">{scope}</data>");
            }
            if let Some(confidence) = node.confidence {
                let _ = write!(
                    out,
                    "<data key=\"confidence\">{}</data>",
                    confidence.score()
                );
            }
            out.push_str("</node>\n");
        }
        for (i, (from, to, relation)) in graph.edges.iter().enumerate() {
            let _ = writeln!(out,
                "    <edge id=\"e{i}\" source=\"{}\" target=\"{}\"><data key=\"relation\">{relation}</data></edge>",
                ids[from.as_str()], ids[to.as_str()]
            );
        }
        out.push_str("  </graph>\n</graphml>\n");
        out
    }
}

fn dot_escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(test)]
mod tests;
