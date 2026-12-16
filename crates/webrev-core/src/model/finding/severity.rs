use super::types::Severity;

/// Markers in an endpoint path that signal a sensitive / high-value target.
const SENSITIVE_MARKERS: &[&str] = &[
    "admin",
    "internal",
    "debug",
    "actuator",
    "/.git",
    "/.env",
    "config",
    "backup",
    "swagger",
    "api-docs",
    "graphql",
    "token",
    "secret",
    "password",
    "passwd",
    "oauth",
    "/sso",
    "upload",
    "console",
    "phpmyadmin",
    "wp-admin",
    ".sql",
    ".bak",
    "/private",
];

/// True when the path contains a `/v<digits>` version segment (e.g. `/v1/`).
fn has_version_segment(path: &str) -> bool {
    path.split('/').any(|seg| {
        seg.len() >= 2 && seg.starts_with('v') && seg[1..].bytes().all(|b| b.is_ascii_digit())
    })
}

/// Map an active-scan vulnerability's `value` text to a severity, by the
/// stable marker phrase each check in `webrev-pipeline::active` writes into
/// it. Keeping the mapping here (next to `endpoint_severity`) means the
/// ruleset can evolve without touching the checks that produce the findings.
pub(super) fn vulnerability_severity(value: &str) -> Severity {
    let v = value.to_ascii_lowercase();
    if v.contains("cors") && v.contains("credentials") {
        Severity::Critical
    } else if v.contains("sql injection")
        || v.contains("exposed sensitive file")
        || v.contains("template expression evaluation")
        || v.contains("path traversal")
        || v.contains("subdomain takeover")
    {
        Severity::High
    } else if v.contains("open redirect")
        || v.contains("reflected parameter")
        || v.contains("cors misconfiguration")
        || v.contains("crlf")
        || v.contains("graphql introspection")
    {
        Severity::Medium
    } else if v.contains("command injection timing signal") {
        // Two independently scaled delays net of a non-executing control is
        // a strong execution signal, even though timing stays a side channel
        // (see EvidenceVerdict::TimingCorrelated) rather than a deterministic
        // proof like template_arithmetic's.
        Severity::High
    } else {
        // SSRF-sink and prototype-pollution leads, missing headers/cookies and
        // other advisory observations remain Low until confirmed dynamically.
        Severity::Low
    }
}

pub(super) fn mcp_tools_severity(value: &str) -> Severity {
    if value.contains("\"privileged_tools\":[]") || !value.contains("\"privileged_tools\":[") {
        Severity::Medium
    } else {
        Severity::High
    }
}

pub(super) fn endpoint_severity(target: &str) -> Severity {
    let t = target.to_ascii_lowercase();
    if SENSITIVE_MARKERS.iter().any(|m| t.contains(m)) {
        Severity::High
    } else if t.contains("/api") || t.contains("/rest/") || has_version_segment(&t) {
        Severity::Medium
    } else {
        Severity::Low
    }
}
