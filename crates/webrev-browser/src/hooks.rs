// crates/webrev-browser/src/hooks.rs
//! JavaScript injected into every page to observe `fetch` and `XMLHttpRequest`
//! calls, recording each into `window.__webrev` for later collection.

use serde::Deserialize;

/// Maximum hook records retained in the page (BUG-9): a page looping
/// `fetch` must not grow this array — or the JSON read back from it —
/// without bound. Overflow is counted in `window.__webrev_dropped` and
/// reported as capture truncation, never silent.
pub const MAX_HOOK_RECORDS: usize = 2000;

/// Installed via `evaluate_on_new_document` so it runs before page scripts.
/// It wraps `fetch` and `XHR.open`, pushing `{method, url, trigger}` records
/// onto `window.__webrev` without altering behaviour. `window.__webrev_trigger`
/// is a label the active-interaction driver sets immediately before clicking
/// an element and clears right after, so any call recorded in between can be
/// attributed to the UI action that caused it (the before/after "diff" that
/// turns a flat endpoint list into "clicking Delete Account calls DELETE
/// /api/account"). Records are count- and length-capped in the page itself.
pub const INSTALL_HOOKS: &str = r"(() => {
  window.__webrev = window.__webrev || [];
  window.__webrev_dropped = window.__webrev_dropped || 0;
  window.__webrev_trigger = null;
  const record = (method, url) => {
    try {
      if (window.__webrev.length >= 2000) {
        window.__webrev_dropped += 1;
        return;
      }
      window.__webrev.push({
        method: String(method || 'GET').slice(0, 16),
        url: String(url).slice(0, 2048),
        trigger: window.__webrev_trigger
          ? String(window.__webrev_trigger).slice(0, 128)
          : null,
      });
    }
    catch (e) { /* never break the page */ }
  };
  const origFetch = window.fetch;
  if (origFetch) {
    window.fetch = function (input, init) {
      const url = (typeof input === 'string') ? input : (input && input.url);
      const method = (init && init.method) || (input && input.method) || 'GET';
      record(method, url);
      return origFetch.apply(this, arguments);
    };
  }
  const origOpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function (method, url) {
    record(method, url);
    return origOpen.apply(this, arguments);
  };
})();";

/// Evaluated after the dwell period to read back the recorded calls as JSON:
/// `{records, dropped}` so in-page truncation is visible to the report.
pub const COLLECT_HOOKS: &str =
    "JSON.stringify({records: window.__webrev || [], dropped: window.__webrev_dropped || 0})";

/// One recorded call, deserialized from the JSON produced by [`COLLECT_HOOKS`].
/// `Debug` redacts the URL (RUST-8).
#[derive(Clone, Deserialize)]
pub struct HookRecord {
    pub method: String,
    pub url: String,
    /// The UI element (label derived from its id/aria-label/text) whose click
    /// was in flight when this call fired, if any. `None` for calls fired
    /// outside an attributed click (page load, timers, scroll handlers).
    #[serde(default)]
    pub trigger: Option<String>,
}

impl std::fmt::Debug for HookRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HookRecord")
            .field("method", &self.method)
            .field("url", &webrev_core::redact_url(&self.url))
            .field("trigger", &self.trigger)
            .finish()
    }
}

/// The [`COLLECT_HOOKS`] payload.
#[derive(Debug, Default, Deserialize)]
pub struct HookLog {
    #[serde(default)]
    pub records: Vec<HookRecord>,
    #[serde(default)]
    pub dropped: usize,
}

impl HookLog {
    /// Parse a collect payload, tolerating the legacy bare-array shape.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        serde_json::from_str::<Self>(raw)
            .or_else(|_| {
                serde_json::from_str::<Vec<HookRecord>>(raw).map(|records| Self {
                    records,
                    dropped: 0,
                })
            })
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ARCH-13: the current `{records, dropped}` payload shape.
    #[test]
    fn parses_object_payload_with_dropped_count() {
        let log = HookLog::parse(
            r#"{"records":[{"method":"GET","url":"https://x.test/api","trigger":"button"}],"dropped":3}"#,
        );
        assert_eq!(log.records.len(), 1);
        assert_eq!(log.records[0].method, "GET");
        assert_eq!(log.dropped, 3);
    }

    /// ARCH-13: the legacy bare-array shape still parses.
    #[test]
    fn parses_legacy_bare_array() {
        let log = HookLog::parse(r#"[{"method":"POST","url":"https://x.test/login"}]"#);
        assert_eq!(log.records.len(), 1);
        assert_eq!(log.dropped, 0);
        assert!(log.records[0].trigger.is_none());
    }

    /// ARCH-13: hostile/garbage payloads degrade to empty, never panic.
    #[test]
    fn garbage_payload_is_empty_not_a_panic() {
        for raw in ["", "not json", "{}", "[{\"method\":1}]", "null"] {
            let log = HookLog::parse(raw);
            assert!(log.records.is_empty(), "{raw:?}");
        }
    }

    /// RUST-8: a recorded URL's token never reaches `{:?}`.
    #[test]
    fn debug_redacts_url_token() {
        let record = HookRecord {
            method: "GET".into(),
            url: "https://x.test/api?token=canary-hook-secret".into(),
            trigger: None,
        };
        let shown = format!("{record:?}");
        assert!(!shown.contains("canary-hook-secret"), "{shown}");
        assert!(shown.contains("x.test"), "{shown}");
    }
}

// ---------------------------------------------------------------------
// TECH-5: DOM Invader lite — sink hooks + canary confirmation.
//
// Observation only: every wrapped setter/function records (when the
// value carries this run's canary) and then calls the native
// implementation with the original arguments, so page behaviour is
// unchanged beyond the canary values the probes inject. The canary
// is random per run; reports carry only a short hash prefix, never
// the token. No stealth is promised: a page that inspects its
// setters can see the wrappers.

/// Maximum sink-hit records retained in the page.
pub const MAX_SINK_RECORDS: usize = 200;

/// Injection vectors, each with its own canary suffix so a hit names
/// the vector that reached the sink.
pub const CANARY_VECTORS: &[&str] = &["fragment", "query", "postmessage", "storage", "form"];

/// Per-run canary token. The full token exists only in this process
/// and in the page; findings carry [`Self::hash_prefix`].
#[derive(Clone)]
pub struct Canary {
    token: String,
}

impl std::fmt::Debug for Canary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Canary")
            .field("hash_prefix", &self.hash_prefix())
            .finish()
    }
}

impl Canary {
    #[must_use]
    pub fn new() -> Self {
        Self {
            token: format!("webrev-canary-{:016x}", rand::random::<u64>()),
        }
    }

    /// Canary value for one injection vector.
    #[must_use]
    pub fn for_vector(&self, vector: &str) -> String {
        format!("{}-{vector}", self.token)
    }

    /// Remove this run's token (and therefore every `-vector` variant)
    /// from text headed for a finding/report. The query probe navigates
    /// to a URL carrying the token, so captured endpoint URLs, stacks
    /// and refusal evidence can all contain it verbatim.
    #[must_use]
    pub fn scrub_text(&self, text: &str) -> String {
        text.replace(&self.token, "[REDACTED]")
    }

    /// Scrub every string field of a finding that can carry captured
    /// page/network text.
    pub fn scrub_finding(&self, finding: &mut webrev_core::Finding) {
        if let webrev_core::FindingKind::Other(kind) = &mut finding.kind {
            *kind = self.scrub_text(kind);
        }
        if let Some(url) = &mut finding.url {
            *url = self.scrub_text(url);
        }
        finding.value = self.scrub_text(&finding.value);
        if let Some(location) = &mut finding.provenance.location {
            *location = self.scrub_text(location);
        }
        for provenance in &mut finding.provenances {
            if let Some(location) = &mut provenance.location {
                *location = self.scrub_text(location);
            }
        }
        for detector in &mut finding.detectors {
            *detector = self.scrub_text(detector);
        }
        finding.justification = self.scrub_text(&finding.justification);
        if let Some(plaintext) = &mut finding.plaintext {
            *plaintext = self.scrub_text(plaintext);
        }
        let scrub_evidence = |evidence: &mut webrev_core::ProbeEvidence| {
            evidence.check = self.scrub_text(&evidence.check);
            if let Some(parameter) = &mut evidence.parameter {
                *parameter = self.scrub_text(parameter);
            }
            evidence.limitation = self.scrub_text(&evidence.limitation);
            for observation in &mut evidence.observations {
                observation.role = self.scrub_text(&observation.role);
                observation.method = self.scrub_text(&observation.method);
                observation.url = self.scrub_text(&observation.url);
                observation.content_type = self.scrub_text(&observation.content_type);
                observation.excerpt = self.scrub_text(&observation.excerpt);
                observation.body = self.scrub_text(&observation.body);
            }
            for line in &mut evidence.diff {
                *line = self.scrub_text(line);
            }
        };
        if let Some(evidence) = &mut finding.evidence {
            scrub_evidence(evidence);
        }
        for evidence in &mut finding.additional_evidence {
            scrub_evidence(evidence);
        }
    }

    /// Short FNV-1a hash prefix identifying the run's canary in
    /// reports without revealing it.
    #[must_use]
    pub fn hash_prefix(&self) -> String {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in self.token.bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        format!("{hash:016x}")[..8].to_owned()
    }
}

impl Default for Canary {
    fn default() -> Self {
        Self::new()
    }
}

/// Sink-hook installation script (evaluate-on-new-document, before
/// page scripts). Wraps the HTML/code/navigation sink setters and
/// functions, chaining to the natives; records only values carrying
/// the canary, with the vector suffix, page URL and a bounded stack.
#[must_use]
pub fn sink_hooks_script(canary: &Canary) -> String {
    let token = serde_json::to_string(&canary.token).expect("string serializes");
    let vectors = serde_json::to_string(CANARY_VECTORS).expect("vectors serialize");
    format!(
        r"(() => {{
  const CANARY = {token};
  const VECTORS = {vectors};
  window.__webrev_sinks = window.__webrev_sinks || [];
  window.__webrev_sinks_dropped = window.__webrev_sinks_dropped || 0;
  const record = (sink, value) => {{
    try {{
      const text = String(value);
      if (!text.includes(CANARY)) return;
      if (window.__webrev_sinks.length >= {MAX_SINK_RECORDS}) {{
        window.__webrev_sinks_dropped += 1;
        return;
      }}
      const vector = VECTORS.find(v => text.includes(CANARY + '-' + v)) || 'unknown';
      window.__webrev_sinks.push({{
        sink: sink,
        vector: vector,
        url: String(location.href).slice(0, 2048),
        stack: String(new Error().stack || '').slice(0, 512),
      }});
    }} catch (e) {{ /* never break the page */ }}
  }};
  const wrapSetter = (proto, prop, sink) => {{
    try {{
      const desc = Object.getOwnPropertyDescriptor(proto, prop);
      if (!desc || !desc.set || desc.configurable === false) return;
      Object.defineProperty(proto, prop, {{
        configurable: true,
        enumerable: desc.enumerable,
        get: desc.get,
        set: function (value) {{
          record(sink, value);
          return desc.set.call(this, value);
        }},
      }});
    }} catch (e) {{}}
  }};
  wrapSetter(Element.prototype, 'innerHTML', 'innerHTML');
  wrapSetter(Element.prototype, 'outerHTML', 'outerHTML');
  if (window.HTMLIFrameElement) wrapSetter(HTMLIFrameElement.prototype, 'srcdoc', 'srcdoc');
  if (window.HTMLAnchorElement) wrapSetter(HTMLAnchorElement.prototype, 'href', 'href');
  if (window.HTMLScriptElement) wrapSetter(HTMLScriptElement.prototype, 'src', 'script.src');
  const wrapMethod = (proto, name, sink, argIndex) => {{
    try {{
      const orig = proto[name];
      if (typeof orig !== 'function') return;
      proto[name] = function () {{
        record(sink, arguments[argIndex]);
        return orig.apply(this, arguments);
      }};
    }} catch (e) {{}}
  }};
  wrapMethod(Element.prototype, 'insertAdjacentHTML', 'insertAdjacentHTML', 1);
  wrapMethod(Element.prototype, 'setHTMLUnsafe', 'setHTMLUnsafe', 0);
  wrapMethod(Document.prototype, 'write', 'document.write', 0);
  wrapMethod(Document.prototype, 'writeln', 'document.writeln', 0);
  const origSetAttribute = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function (name, value) {{
    const attr = String(name).toLowerCase();
    if (['href', 'src', 'srcdoc', 'action', 'formaction'].includes(attr)
        || attr.startsWith('on')) {{
      record('setAttribute(' + attr + ')', value);
    }}
    return origSetAttribute.apply(this, arguments);
  }};
  const origEval = window.eval;
  window.eval = function (code) {{
    record('eval', code);
    return origEval.apply(this, arguments);
  }};
  const OrigFunction = window.Function;
  const WrappedFunction = function () {{
    record('Function', arguments[arguments.length - 1]);
    return OrigFunction.apply(this, arguments);
  }};
  WrappedFunction.prototype = OrigFunction.prototype;
  window.Function = WrappedFunction;
}})();"
    )
}

/// Read back sink hits as JSON `{records, dropped}`.
pub const COLLECT_SINK_HOOKS: &str = "JSON.stringify({records: window.__webrev_sinks || [], \
dropped: window.__webrev_sinks_dropped || 0})";

/// One canary-in-sink observation. `Debug` redacts the URL/stack.
#[derive(Clone, Deserialize)]
pub struct SinkHit {
    pub sink: String,
    pub vector: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub stack: String,
}

impl std::fmt::Debug for SinkHit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SinkHit")
            .field("sink", &self.sink)
            .field("vector", &self.vector)
            .field("url", &webrev_core::redact_url(&self.url))
            .field("stack_len", &self.stack.len())
            .finish()
    }
}

/// The [`COLLECT_SINK_HOOKS`] payload.
#[derive(Debug, Default, Deserialize)]
pub struct SinkLog {
    #[serde(default)]
    pub records: Vec<SinkHit>,
    #[serde(default)]
    pub dropped: usize,
}

impl SinkLog {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        serde_json::from_str(raw).unwrap_or_default()
    }
}

/// Turn sink hits into confirmed DOM-XSS findings (TECH-5/11):
/// deduplicated by vector+sink, score 98, status Confirmed, canary
/// identified by hash prefix only. The value wording clusters with a
/// static candidate for the same source family/sink/page in the
/// store, lifting it to Confirmed.
#[must_use]
pub fn sink_findings(
    hits: &[SinkHit],
    page_url: &str,
    session: webrev_core::SessionId,
    canary: &Canary,
) -> Vec<webrev_core::Finding> {
    let mut seen = std::collections::BTreeSet::new();
    let mut findings = Vec::new();
    let page_url = canary.scrub_text(page_url);
    for hit in hits {
        let sink: String = canary.scrub_text(&hit.sink).chars().take(64).collect();
        let vector: String = canary.scrub_text(&hit.vector).chars().take(32).collect();
        if !seen.insert((vector.clone(), sink.clone())) {
            continue;
        }
        let mut finding = webrev_core::Finding::new(
            session,
            webrev_core::FindingKind::Vulnerability,
            Some(page_url.clone()),
            format!("DOM XSS (dynamic confirmed): {vector} canary -> {sink}"),
            webrev_core::Confidence::High,
            webrev_core::Provenance::new(webrev_core::Source::Browser, Some(page_url.clone())),
        )
        .with_confidence_score(98)
        .with_severity(webrev_core::Severity::High);
        finding.status = webrev_core::FindingStatus::Confirmed;
        finding.detectors.push("dom-invader-lite".to_owned());
        finding.justification = format!(
            "Canary (hash {}) injected via the {vector} vector was observed reaching \
             the {sink} sink at runtime. The canary value itself is not reported. \
             Stack (scrubbed): {}",
            canary.hash_prefix(),
            webrev_core::Sanitizer::scrub_for_debug(
                &canary
                    .scrub_text(&hit.stack)
                    .chars()
                    .take(256)
                    .collect::<String>()
            )
        );
        findings.push(finding);
    }
    findings
}

#[cfg(test)]
mod sink_hook_tests {
    use super::*;

    #[test]
    fn sink_hooks_wrap_and_chain_native_setters() {
        let canary = Canary::new();
        let script = sink_hooks_script(&canary);
        for needle in [
            "innerHTML",
            "outerHTML",
            "srcdoc",
            "insertAdjacentHTML",
            "document.write",
            "setAttribute",
            "desc.set.call(this, value)",
            "orig.apply(this, arguments)",
            "origEval.apply",
        ] {
            assert!(script.contains(needle), "missing {needle}");
        }
        // Records only canary values, capped.
        assert!(script.contains("includes(CANARY)"));
        assert!(script.contains(&MAX_SINK_RECORDS.to_string()));
    }

    #[test]
    fn canary_findings_never_carry_the_token() {
        let canary = Canary::new();
        let hits = vec![
            SinkHit {
                sink: "innerHTML".into(),
                vector: "fragment".into(),
                url: "https://x.test/?token=secret".into(),
                stack: format!(
                    "at foo (https://x.test/?webrev_canary={}-query)",
                    canary.token
                ),
            },
            SinkHit {
                sink: "innerHTML".into(),
                vector: "fragment".into(),
                url: String::new(),
                stack: String::new(),
            },
        ];
        let findings = sink_findings(
            &hits,
            "https://x.test/",
            webrev_core::SessionId::new(),
            &canary,
        );
        assert_eq!(findings.len(), 1, "deduped by vector+sink");
        let finding = &findings[0];
        assert_eq!(finding.status, webrev_core::FindingStatus::Confirmed);
        assert_eq!(finding.confidence_score, Some(98));
        let serialized = serde_json::to_string(finding).unwrap();
        assert!(!serialized.contains(&canary.token), "{serialized}");
        assert!(serialized.contains(&canary.hash_prefix()));
        assert!(!format!("{canary:?}").contains(&canary.token));
        // Clusters with the static candidate for the same flow.
        let static_candidate = webrev_core::Finding::new(
            webrev_core::SessionId::new(),
            webrev_core::FindingKind::Config,
            None,
            "DOM XSS: location.hash -> slice -> el.innerHTML",
            webrev_core::Confidence::Medium,
            webrev_core::Provenance::new(
                webrev_core::Source::JsAst,
                Some("https://x.test/".into()),
            ),
        );
        assert_eq!(finding.dedup_key(), static_candidate.dedup_key());
    }

    #[test]
    fn sink_log_parse_tolerates_garbage() {
        assert!(SinkLog::parse("nope").records.is_empty());
        let log = SinkLog::parse(
            r#"{"records":[{"sink":"eval","vector":"query","url":"https://x/","stack":""}],"dropped":2}"#,
        );
        assert_eq!(log.records.len(), 1);
        assert_eq!(log.dropped, 2);
    }
}
