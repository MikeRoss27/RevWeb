//! Cross-module batch pass: [`DomSinkExtractor::extract_modules`] and the
//! retained-input collection feeding it.

use super::super::{
    Confidence, ContentKind, DomSinkExtractor, ExtractInput, Finding, FindingKind, Provenance,
    Source, VisitWith,
};
use super::{
    callable_registry, handlers, locations, parse, seed_imports, summarize, Exports, ParsedModule,
    TaintVisitor, MAX_LINK_PASSES, MAX_MODULES, MAX_MODULE_BYTES, MAX_TOTAL_BYTES,
};
use std::collections::{BTreeMap, BTreeSet};
use url::Url;

impl DomSinkExtractor {
    /// Extract additional static candidates across explicit ES-module imports.
    /// Inputs must belong to one session and retain their fetched final URLs.
    /// Files remain separate ASTs. Work is capped at 128 modules, 512 KiB per
    /// module, 8 MiB total and eight linking passes. Inputs beyond those caps
    /// remain covered by ordinary single-file extraction. No network I/O or
    /// runtime execution occurs; a candidate is never `Confirmed`.
    pub fn retain_module_input(inputs: &mut Vec<ExtractInput>, input: ExtractInput) {
        if input.kind == ContentKind::JavaScript
            && input.url.is_some()
            && (input.body.contains("import") || input.body.contains("export"))
            && input.body.len() <= MAX_MODULE_BYTES
            && inputs.len() < MAX_MODULES
            && inputs.iter().map(|item| item.body.len()).sum::<usize>() + input.body.len()
                <= MAX_TOTAL_BYTES
        {
            inputs.push(input);
        }
    }

    /// Analyze a bounded collection of fetched ES modules. See
    /// [`Self::retain_module_input`] for incremental input collection.
    #[must_use]
    #[allow(clippy::too_many_lines)] // bounded linking pipeline, sequential by design
    pub fn extract_modules(inputs: &[ExtractInput]) -> Vec<Finding> {
        let Some(session) = inputs.first().map(|input| input.session_id) else {
            return Vec::new();
        };
        // Apply every bound before URL counting, substring scans and parsing.
        // Rejected parses still consume their byte budget.
        let mut bytes = 0usize;
        let candidates: Vec<_> = inputs
            .iter()
            .take(MAX_MODULES)
            .filter(|input| {
                if input.session_id != session
                    || input.body.len() > MAX_MODULE_BYTES
                    || bytes.saturating_add(input.body.len()) > MAX_TOTAL_BYTES
                {
                    return false;
                }
                bytes += input.body.len();
                true
            })
            .collect();
        if !candidates.iter().any(|input| input.body.contains("import")) {
            return Vec::new();
        }
        let mut url_counts = BTreeMap::new();
        for input in &candidates {
            if let Some(url) = input.url.as_deref().and_then(|url| Url::parse(url).ok()) {
                *url_counts.entry(url.to_string()).or_insert(0usize) += 1;
            }
        }
        let owned: Vec<_> = candidates
            .into_iter()
            .filter_map(|input| {
                let (url, module) = parse(input)?;
                // Conflicting versions of one URL cannot be linked safely.
                (url_counts.get(url.as_str()) == Some(&1)).then_some((url, module))
            })
            .collect();
        let parsed: Vec<_> = owned
            .iter()
            .map(|(url, module)| ParsedModule {
                url: url.clone(),
                module,
            })
            .collect();
        let mut exports = Exports::new();
        for _ in 0..MAX_LINK_PASSES {
            let mut next = Exports::new();
            for module in &parsed {
                for (name, value) in summarize(module, &exports) {
                    next.insert((module.url.to_string(), name), value);
                }
            }
            if exports == next {
                break;
            }
            exports = next;
        }
        let mut findings = Vec::new();
        for module in &parsed {
            let (mut visitor, imports) = seed_imports(module, &exports);
            if imports.is_empty() {
                continue;
            }
            visitor.prescan_message_handlers(module.module);
            visitor.prescan_components(module.module);
            module.module.visit_with(&mut visitor);
            let mut local = TaintVisitor::new();
            local.prescan_message_handlers(module.module);
            local.prescan_components(module.module);
            module.module.visit_with(&mut local);
            let local_traces: BTreeSet<_> =
                local.traces.into_iter().map(|(value, _)| value).collect();
            let trace_scores: BTreeMap<String, u8> = visitor
                .traces
                .iter()
                .map(|(value, _)| value.clone())
                .zip(visitor.trace_scores.iter().copied())
                .collect();
            let mut seen = BTreeSet::new();
            for (value, _) in visitor.traces {
                if local_traces.contains(&value) || !seen.insert(value.clone()) {
                    continue;
                }
                let origin = value
                    .strip_prefix("DOM XSS: ")
                    .and_then(|flow| flow.rsplit_once(" -> "))
                    .map_or("", |(origin, _)| origin);
                let mut finding = Finding::new(
                    session,
                    FindingKind::Config,
                    None,
                    value.clone(),
                    Confidence::Medium,
                    Provenance::new(Source::JsAst, Some(module.url.to_string())),
                );
                finding.status = webrev_core::FindingStatus::Suspicious;
                finding.detectors.push("dom-sinks-modules".to_owned());
                // Cross-module linking is indirect evidence: keep the
                // calibrated score but cap the level at Medium.
                if let Some(score) = trace_scores.get(&value) {
                    finding = finding.with_confidence_score((*score).min(74));
                }
                "Static source-to-sink candidate linked through explicit ES-module value imports or direct calls to summarized exported functions. Runtime reachability, sanitizer context and exploitability remain unverified.".clone_into(&mut finding.justification);
                let mut evidence_locations = locations(origin, module, &imports);
                if let Some(extra) = visitor.linked_trace_locations.get(&value) {
                    evidence_locations.extend(extra.iter().cloned());
                }
                finding.provenances = evidence_locations
                    .into_iter()
                    .map(|url| Provenance::new(Source::JsAst, Some(url)))
                    .collect();
                findings.push(finding);
            }
        }
        findings.extend(Self::cross_module_message_handler_findings(
            session, &parsed,
        ));
        findings
    }

    /// `window.addEventListener('message', imported)` in one module, where
    /// `imported` resolves (named or default import, no re-export hop) to a
    /// top-level `function` declaration in another module: that declaration's
    /// first parameter is seeded as `event.data` and its body analyzed exactly
    /// as a same-file `message` handler would be. See [`handlers`] for the
    /// precise, deliberately narrow boundaries of this linking.
    fn cross_module_message_handler_findings(
        session: webrev_core::SessionId,
        parsed: &[ParsedModule<'_>],
    ) -> Vec<Finding> {
        let mut target_spans: BTreeMap<String, BTreeSet<(usize, usize)>> = BTreeMap::new();
        let mut registrations: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for module in parsed {
            let mut idents = handlers::MessageHandlerIdents::default();
            module.module.visit_with(&mut idents);
            for name in idents.0 {
                let Some((target_url, exported_name)) =
                    handlers::imported_identifier(module, &name)
                else {
                    continue;
                };
                let Some(target) = parsed.iter().find(|m| m.url.as_str() == target_url) else {
                    continue;
                };
                let Some(span) = handlers::exported_function(target, &exported_name) else {
                    continue;
                };
                target_spans
                    .entry(target_url.clone())
                    .or_default()
                    .insert(span);
                registrations
                    .entry(target_url)
                    .or_default()
                    .insert(module.url.to_string());
            }
        }
        let mut findings = Vec::new();
        for module in parsed {
            let Some(spans) = target_spans.get(module.url.as_str()) else {
                continue;
            };
            let mut visitor = TaintVisitor::new();
            visitor.handler_spans.clone_from(spans);
            callable_registry(module, &BTreeMap::new(), false).seed(&mut visitor);
            visitor.prescan_message_handlers(module.module);
            visitor.prescan_components(module.module);
            module.module.visit_with(&mut visitor);
            let registering = registrations
                .get(module.url.as_str())
                .cloned()
                .unwrap_or_default();
            let mut seen = BTreeSet::new();
            for (value, _) in visitor.traces {
                if !seen.insert(value.clone()) {
                    continue;
                }
                let mut finding = Finding::new(
                    session,
                    FindingKind::Config,
                    None,
                    value.clone(),
                    Confidence::Medium,
                    Provenance::new(Source::JsAst, Some(module.url.to_string())),
                );
                finding.status = webrev_core::FindingStatus::Suspicious;
                finding.detectors.push("dom-sinks-modules".to_owned());
                "Static source-to-sink candidate: a `message` event handler imported across an ES-module boundary and registered with addEventListener('message', <imported identifier>) in another module. Runtime reachability, sanitizer context and exploitability remain unverified.".clone_into(&mut finding.justification);
                let mut provenances = BTreeSet::from([module.url.to_string()]);
                provenances.extend(registering.iter().cloned());
                finding.provenances = provenances
                    .into_iter()
                    .map(|url| Provenance::new(Source::JsAst, Some(url)))
                    .collect();
                findings.push(finding);
            }
        }
        findings
    }
}
