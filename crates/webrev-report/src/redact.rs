// crates/webrev-report/src/redact.rs
//! Credential masking applied when a report leaves the process.
//!
//! A scan records what the target sent, so URLs, response excerpts and the
//! free text of findings can carry live credentials (`?token=...`, a bearer in
//! a captured WebSocket frame, a JWT in a path). [`SessionReport::redacted`]
//! returns a copy with those masked; [`SessionReport::render`] and
//! [`SessionReport::export_json`] call it only when the caller asks for it
//! (`--redact`). An exported report is raw by default: it is the deliverable
//! of a bug-bounty run and the proof of a finding lives in those values.
//!
//! What is kept on purpose: `Finding::plaintext` of a secret finding (the
//! detected credential is the deliverable, see `docs/security.md`) and its
//! fingerprint `value`. Detection runs on the original findings; only this
//! output copy is altered.

use crate::json::SessionReport;
use webrev_core::{
    redact_url, Endpoint, Finding, FindingKind, Mission, ProbeEvidence, Provenance, Sanitizer,
};

/// Masks URLs and free text with the shared sanitizer.
pub(crate) struct Masker {
    sanitizer: Sanitizer,
}

impl Masker {
    pub(crate) fn new() -> Self {
        Self {
            sanitizer: Sanitizer::with_default_patterns(),
        }
    }

    /// A field that holds one URL or path.
    pub(crate) fn url(&self, raw: &str) -> String {
        self.sanitizer.scrub(&redact_url(raw))
    }

    /// Free text: every absolute URL goes through [`redact_url`], then the
    /// sanitizer masks key/value pairs and known token shapes. Text that is a
    /// JSON document is masked leaf by leaf so it stays parseable.
    pub(crate) fn text(&self, raw: &str) -> String {
        let trimmed = raw.trim_start();
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            if let Ok(mut doc) = serde_json::from_str::<serde_json::Value>(raw) {
                if self.json(&mut doc) {
                    // Only re-serialize when a leaf changed: key order and
                    // spacing of untouched documents stay as captured.
                    return serde_json::to_string(&doc).unwrap_or_else(|_| self.plain(raw));
                }
                return raw.to_owned();
            }
        }
        self.plain(raw)
    }

    /// Mask the string leaves of a JSON document; true when any changed.
    fn json(&self, value: &mut serde_json::Value) -> bool {
        use serde_json::Value;
        match value {
            Value::String(text) => {
                let masked = self.plain(text);
                let changed = masked != *text;
                *text = masked;
                changed
            }
            Value::Array(items) => items.iter_mut().fold(false, |acc, v| self.json(v) | acc),
            Value::Object(map) => {
                // A `"password": "hunter2"` pair is invisible to the text
                // patterns once split into key and leaf, so judge the pair.
                let mut changed = false;
                for (key, leaf) in map.iter_mut() {
                    // A numeric credential (`"password": 123456`) is not a
                    // string leaf; judge the pair the same way and mask the
                    // number when the name is a credential name. Counters
                    // (`token_count`) and object ids do not match the pair
                    // patterns and stay readable.
                    if let Value::Number(number) = leaf {
                        let pair = format!("{key}: {number}");
                        if self.sanitizer.scrub(&pair) != pair {
                            *leaf = Value::String("[REDACTED]".to_owned());
                            changed = true;
                            continue;
                        }
                    }
                    if let Value::String(text) = leaf {
                        let pair = format!("{key}: {text}");
                        if self.plain(text) == *text && self.sanitizer.scrub(&pair) != pair {
                            "[REDACTED]".clone_into(text);
                            changed = true;
                            continue;
                        }
                    }
                    changed |= self.json(leaf);
                }
                changed
            }
            _ => false,
        }
    }

    fn plain(&self, raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        let mut rest = raw;
        while let Some(at) = rest.find("://") {
            let before = &rest[..at];
            let start = before
                .char_indices()
                .rev()
                .find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
                .map_or(0, |(i, c)| i + c.len_utf8());
            let after = &rest[at + 3..];
            let end = after
                .find(|c: char| {
                    c.is_whitespace()
                        || matches!(c, '"' | '\'' | '<' | '>' | '`' | ')' | ']' | '}' | '\\')
                })
                .unwrap_or(after.len());
            out.push_str(&rest[..start]);
            out.push_str(&redact_url(&rest[start..at + 3 + end]));
            rest = &rest[at + 3 + end..];
        }
        out.push_str(rest);
        self.sanitizer.scrub(&Self::relative_urls(&out))
    }

    /// Mask relative URLs (`/api/users/1?token=abc`, also after a method as in
    /// `UNKNOWN /api/users/1?token=abc`) with the same [`redact_url`] logic as
    /// the `url` fields, so one secret is never masked in one field and left
    /// readable in another. Unlike the sanitizer's key/value patterns this also
    /// hides values shorter than four characters.
    fn relative_urls(text: &str) -> String {
        fn flush(token: &mut String, out: &mut String) {
            let lead = token
                .find(|c: char| !matches!(c, '"' | '\'' | '(' | '[' | '{' | '`' | '<'))
                .unwrap_or(token.len());
            let (prefix, body) = token.split_at(lead);
            out.push_str(prefix);
            if body.starts_with('/') && !body.starts_with("//") {
                // Closing quotes and sentence punctuation are not part of the
                // URL: keep them out of the masked value so they survive.
                let end = body
                    .trim_end_matches(|c: char| {
                        matches!(
                            c,
                            '"' | '\'' | ')' | ']' | '}' | '`' | '>' | ',' | ';' | '.'
                        )
                    })
                    .len();
                out.push_str(&redact_url(&body[..end]));
                out.push_str(&body[end..]);
            } else {
                out.push_str(body);
            }
            token.clear();
        }
        let mut out = String::with_capacity(text.len());
        let mut token = String::new();
        for c in text.chars() {
            if c.is_whitespace() {
                flush(&mut token, &mut out);
                out.push(c);
            } else {
                token.push(c);
            }
        }
        flush(&mut token, &mut out);
        out
    }

    /// Identifier-shaped field (detector, check, kind, role, summary
    /// key): normal text masking plus any long mixed-case/digit run,
    /// which in such a field can only be an embedded credential.
    fn identifier(&self, raw: &str) -> String {
        let masked = self.text(raw);
        let mut out = String::with_capacity(masked.len());
        let mut run = String::new();
        let flush = |run: &mut String, out: &mut String| {
            let credential_shaped = run.len() >= 16
                && run.bytes().any(|b| b.is_ascii_digit())
                && run.bytes().any(|b| b.is_ascii_lowercase())
                && run.bytes().any(|b| b.is_ascii_uppercase());
            out.push_str(if credential_shaped { "[REDACTED]" } else { run });
            run.clear();
        };
        for c in masked.chars() {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~' | '+' | '/' | '=') {
                run.push(c);
            } else {
                flush(&mut run, &mut out);
                out.push(c);
            }
        }
        flush(&mut run, &mut out);
        out
    }

    fn opt_url(&self, value: &mut Option<String>) {
        if let Some(v) = value {
            *v = self.url(v);
        }
    }

    fn provenance(&self, provenance: &mut Provenance) {
        self.opt_url(&mut provenance.location);
    }

    fn evidence(&self, evidence: &mut ProbeEvidence) {
        evidence.check = self.identifier(&evidence.check);
        if let Some(parameter) = &mut evidence.parameter {
            *parameter = self.text(parameter);
        }
        evidence.limitation = self.text(&evidence.limitation);
        for observation in &mut evidence.observations {
            observation.role = self.identifier(&observation.role);
            observation.method = self.identifier(&observation.method);
            observation.content_type = self.identifier(&observation.content_type);
            observation.url = self.url(&observation.url);
            observation.excerpt = self.text(&observation.excerpt);
            observation.body = self.text(&observation.body);
        }
        for line in &mut evidence.diff {
            *line = self.diff_line(line);
        }
    }

    /// `path: <a> ≠ <b>` holds two values of the same field. Scrubbed as one
    /// string, a masked first value can shield the second, so each side is
    /// scrubbed alone under its field name; a line that is not in that shape
    /// goes through plain `text`.
    fn diff_line(&self, line: &str) -> String {
        let Some((path, values)) = line.split_once(": ") else {
            return self.text(line);
        };
        let Some((a, b)) = values.split_once(" ≠ ") else {
            return self.text(line);
        };
        format!(
            "{path}: {} ≠ {}",
            self.diff_value(path, a),
            self.diff_value(path, b)
        )
    }

    /// Scrub one value as the member of a JSON object named like the field, so
    /// a sensitive name masks it exactly as it does in a body. Fails closed:
    /// if the wrapper does not survive scrubbing, the value is hidden.
    fn diff_value(&self, path: &str, value: &str) -> String {
        let leaf = path.rsplit('.').next().unwrap_or(path);
        let leaf = leaf.split('[').next().unwrap_or(leaf);
        let wrapped = self.text(&format!("{{\"{leaf}\":{value}}}"));
        wrapped
            .strip_prefix(&format!("{{\"{leaf}\":"))
            .and_then(|rest| rest.strip_suffix('}'))
            .map_or_else(|| "[REDACTED]".to_owned(), str::to_owned)
    }

    fn finding(&self, finding: &mut Finding) {
        if let FindingKind::Other(kind) = &mut finding.kind {
            *kind = self.identifier(kind);
        }
        for detector in &mut finding.detectors {
            *detector = self.identifier(detector);
        }
        self.opt_url(&mut finding.url);
        self.provenance(&mut finding.provenance);
        for provenance in &mut finding.provenances {
            self.provenance(provenance);
        }
        finding.justification = self.text(&finding.justification);
        if let Some(evidence) = &mut finding.evidence {
            self.evidence(evidence);
        }
        for evidence in &mut finding.additional_evidence {
            self.evidence(evidence);
        }
        if finding.kind == FindingKind::Secret {
            // `value` is the HMAC fingerprint and `plaintext` the detected
            // credential: both are the finding itself.
            return;
        }
        finding.value = self.text(&finding.value);
        if let Some(plaintext) = &mut finding.plaintext {
            *plaintext = self.text(plaintext);
        }
    }

    fn endpoint(&self, endpoint: &mut Endpoint) {
        endpoint.url = self.url(&endpoint.url);
    }

    fn mission(&self, mission: &mut Mission) {
        mission.name = self.text(&mission.name);
        for rule in mission
            .scope
            .include
            .iter_mut()
            .chain(mission.scope.exclude.iter_mut())
        {
            *rule = self.text(rule);
        }
        for seed in &mut mission.seeds {
            *seed = self.url(seed);
        }
    }
}

impl SessionReport {
    /// A copy of the report with credentials masked in mission name and
    /// seeds, endpoint and finding URLs, finding text and probe evidence.
    ///
    /// Counts and the summary are unchanged; two endpoints that differed only
    /// by a masked segment stay two entries. Applying it twice gives the same
    /// result. Secret findings keep their detected plaintext and fingerprint.
    #[must_use]
    pub fn redacted(&self) -> Self {
        let masker = Masker::new();
        let mut out = self.clone();
        masker.mission(&mut out.mission);
        for map in [
            &mut out.summary.by_kind,
            &mut out.summary.by_confidence,
            &mut out.summary.by_severity,
            &mut out.summary.by_status,
            &mut out.summary.endpoints_by_scope,
            &mut out.summary.endpoints_by_evidence_tier,
        ] {
            let old = std::mem::take(map);
            for (key, count) in old {
                *map.entry(masker.identifier(&key)).or_insert(0) += count;
            }
        }
        out.endpoints.iter_mut().for_each(|e| masker.endpoint(e));
        out.findings.iter_mut().for_each(|f| masker.finding(f));
        out.redacted = true;
        out
    }
}

#[cfg(test)]
mod tests;
