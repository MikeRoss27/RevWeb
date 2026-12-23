use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The category of a finding.
///
/// Serialized as its variant name (`"Endpoint"`, …), exactly as the
/// derived impl always wrote it. Deserialization is tolerant
/// (RUST-9): an unknown name from a newer binary becomes
/// [`FindingKind::Other`] carrying the original string, so an older
/// binary can still read, summarize and re-emit the report instead
/// of failing the whole parse.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// A reachable API / network endpoint.
    Endpoint,
    /// A credential-like token. The stored `value` is a fingerprint; the
    /// detected credential is always kept in `plaintext` for analysis.
    Secret,
    /// A `sourceMappingURL` reference to a JS source map.
    SourceMap,
    /// An HTML `<form>` and its action target.
    Form,
    /// A hyperlink (`<a href>`) worth noting.
    Link,
    /// A referenced script resource.
    Script,
    /// A client-side (SPA router) route path.
    Route,
    /// A GraphQL operation (query / mutation / subscription).
    GraphQl,
    /// A detected technology, framework, or SaaS/BaaS (e.g. React, Supabase).
    Technology,
    /// A request parameter / JSON body key / form field name (fuzz wordlist).
    Parameter,
    /// An HTTP header name the target code reads or sets (wordlist mining
    /// candidate, extracted statically; never a weakness by itself).
    HeaderName,
    /// An embedded configuration constant, feature flag, or app-manifest
    /// setting (e.g. a `baseURL`/`apiVersion` property, a `DEBUG` flag, a web
    /// app manifest's `start_url`).
    Config,
    /// A WebSocket frame payload observed during a dynamic scan. Captured so
    /// an operator can replay the exchange with a tool of their choosing
    /// (webrev itself only observes; it does not resend traffic).
    WebSocketFrame,
    /// An active-probe replay or bounded mutation of a captured
    /// [`Self::WebSocketFrame`]: verbatim resend to check reproducibility, or
    /// a field substitution resent under a second account. Never a
    /// vulnerability verdict by itself — a cross-account match is reported as
    /// [`Self::Idor`] instead, with this kind reserved for the executed
    /// probe's own proof (observed response, refusal, or inconclusive). See
    /// `webrev_pipeline::active::ws_replay`.
    WebSocketReplay,
    /// An active-probe result: a concrete, observed weakness (missing
    /// security header, CORS misconfiguration, open redirect, reflected or
    /// error-signalled injection, exposed sensitive file). See
    /// [`crate::model::finding::Severity`] for how the specific issue maps
    /// to a priority.
    Vulnerability,
    /// A resource that returned a successful response without the
    /// mission's authentication material attached (IDOR-lite / broken
    /// access control signal).
    Idor,
    /// Actual active-probe coverage, including failed and skipped work.
    ScanCoverage,
    /// A GraphQL schema recovered via a live introspection probe (query
    /// and mutation field names, type count). Distinct from
    /// [`FindingKind::GraphQl`], which is a client-side operation name
    /// extracted statically, never fetched over the network.
    GraphQlSchema,
    /// An MCP tool list recovered via an unauthenticated `initialize` +
    /// `tools/list` handshake (tool names, descriptions, and the subset
    /// whose name matches a privileged-verb heuristic). Both calls are
    /// read-only per the MCP specification (capability negotiation and
    /// enumeration, never `tools/call`), the same justification
    /// [`FindingKind::GraphQlSchema`] relies on for its own POST exception.
    McpTools,
    /// A kind this binary does not know, preserved verbatim from a
    /// report written by a newer version (RUST-9). Never produced by
    /// this binary's own extractors.
    Other(String),
}

impl Serialize for FindingKind {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(match self {
            Self::Endpoint => "Endpoint",
            Self::Secret => "Secret",
            Self::SourceMap => "SourceMap",
            Self::Form => "Form",
            Self::Link => "Link",
            Self::Script => "Script",
            Self::Route => "Route",
            Self::GraphQl => "GraphQl",
            Self::Technology => "Technology",
            Self::Parameter => "Parameter",
            Self::HeaderName => "HeaderName",
            Self::Config => "Config",
            Self::WebSocketFrame => "WebSocketFrame",
            Self::WebSocketReplay => "WebSocketReplay",
            Self::Vulnerability => "Vulnerability",
            Self::Idor => "Idor",
            Self::ScanCoverage => "ScanCoverage",
            Self::GraphQlSchema => "GraphQlSchema",
            Self::McpTools => "McpTools",
            Self::Other(name) => name,
        })
    }
}

impl<'de> Deserialize<'de> for FindingKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        Ok(match name.as_str() {
            "Endpoint" => Self::Endpoint,
            "Secret" => Self::Secret,
            "SourceMap" => Self::SourceMap,
            "Form" => Self::Form,
            "Link" => Self::Link,
            "Script" => Self::Script,
            "Route" => Self::Route,
            "GraphQl" => Self::GraphQl,
            "Technology" => Self::Technology,
            "Parameter" => Self::Parameter,
            "HeaderName" => Self::HeaderName,
            "Config" => Self::Config,
            "WebSocketFrame" => Self::WebSocketFrame,
            "WebSocketReplay" => Self::WebSocketReplay,
            "Vulnerability" => Self::Vulnerability,
            "Idor" => Self::Idor,
            "ScanCoverage" => Self::ScanCoverage,
            "GraphQlSchema" => Self::GraphQlSchema,
            "McpTools" => Self::McpTools,
            _ => Self::Other(name),
        })
    }
}

impl FindingKind {
    /// Short stable slug, used for dedup keys and JSON/TUI labels.
    /// An unknown kind's slug is its preserved name.
    #[must_use]
    pub fn slug(&self) -> &str {
        match self {
            Self::Endpoint => "endpoint",
            Self::Secret => "secret",
            Self::SourceMap => "sourcemap",
            Self::Form => "form",
            Self::Link => "link",
            Self::Script => "script",
            Self::Route => "route",
            Self::GraphQl => "graphql",
            Self::Technology => "technology",
            Self::Parameter => "parameter",
            Self::HeaderName => "header_name",
            Self::Config => "config",
            Self::WebSocketFrame => "ws_frame",
            Self::WebSocketReplay => "ws_replay",
            Self::Vulnerability => "vulnerability",
            Self::Idor => "idor",
            Self::ScanCoverage => "scan_coverage",
            Self::GraphQlSchema => "graphql_schema",
            Self::McpTools => "mcp_tools",
            Self::Other(name) => name,
        }
    }
}
