use super::RelationGraph;
use std::collections::{BTreeSet, HashMap};
use webrev_core::{
    normalize_url, Endpoint, Finding, FindingKind, Method, Provenance, Scope, Source,
};

pub(super) fn endpoint_key(endpoint: &Endpoint) -> String {
    endpoint_key_for(endpoint.method, &endpoint.url)
}

pub(super) fn endpoint_key_for(method: Method, url: &str) -> String {
    format!("endpoint:{method} {url}")
}

pub(super) fn component_key(location: &str) -> String {
    format!("component:{location}")
}

/// A `component` node is a location findings carry provenance to, covering
/// both pages and script/stylesheet sources. Classifying it by file
/// extension is a strictly cosmetic refinement of the existing "component"
/// key namespace (so every prior edge/key stays byte-identical) — it does
/// not add or remove any relation.
pub(super) fn component_kind(location: &str) -> &'static str {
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

pub(super) fn parameter_key(name: &str) -> String {
    format!("parameter:{name}")
}

pub(super) fn resource_key(target: &str) -> String {
    format!("resource:{target}")
}

pub(super) fn framework_key(name: &str) -> String {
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

pub(super) fn query_names(url: &str) -> impl Iterator<Item = &str> {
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
pub(super) struct EndpointIndex<'a> {
    endpoints: &'a [&'a Endpoint],
    by_url: HashMap<&'a str, Vec<usize>>,
    by_path: HashMap<&'a str, Vec<usize>>,
}

impl<'a> EndpointIndex<'a> {
    pub(super) fn new(endpoints: &'a [&'a Endpoint]) -> Self {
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

    pub(super) fn matching(&self, finding: &Finding) -> Option<&'a Endpoint> {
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
pub(super) fn add_resource_edge(
    graph: &mut RelationGraph,
    finding: &Finding,
    relation: &'static str,
) {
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
pub(super) fn link_component(
    graph: &mut RelationGraph,
    finding: &Finding,
    to: &str,
    relation: &'static str,
) {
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
pub(super) fn link_browser_observation(
    graph: &mut RelationGraph,
    finding: &Finding,
    already_masked: bool,
) {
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
