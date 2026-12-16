//! Read concrete prerendered paths from a Nuxt application manifest.

use crate::traits::{ContentKind, ExtractInput, Extractor};
use serde_json::Value;
use std::collections::BTreeSet;
use webrev_core::{Confidence, Finding, FindingKind, Provenance, Source};

/// Nuxt build metadata extractor.
pub struct NuxtExtractor;

impl Extractor for NuxtExtractor {
    fn name(&self) -> &'static str {
        "nuxt"
    }

    fn priority(&self) -> u8 {
        51
    }

    fn applies_to(&self, input: &ExtractInput) -> bool {
        input.kind == ContentKind::Json && input.url.as_deref().and_then(manifest_id).is_some()
    }

    fn extract(&self, input: &ExtractInput) -> Vec<Finding> {
        if !self.applies_to(input) {
            return Vec::new();
        }
        let Ok(value) = serde_json::from_str::<Value>(&input.body) else {
            return Vec::new();
        };
        let Some((id, prerendered)) = app_manifest(input.url.as_deref(), &value) else {
            return Vec::new();
        };

        let provenance = Provenance::new(Source::Manifest, input.url.clone());
        let paths: BTreeSet<_> = prerendered
            .iter()
            .filter_map(Value::as_str)
            .filter(|path| concrete_path(path))
            .collect();
        let mut findings = Vec::with_capacity(paths.len() + 1);
        findings.push(Finding::new(
            input.session_id,
            FindingKind::Config,
            None,
            format!("nuxt buildId = {id}"),
            Confidence::High,
            provenance.clone(),
        ));
        findings.extend(paths.into_iter().map(|path| {
            Finding::new(
                input.session_id,
                FindingKind::Route,
                None,
                path,
                Confidence::High,
                provenance.clone(),
            )
        }));
        findings
    }
}

fn manifest_id(url: &str) -> Option<&str> {
    let path = url.split(['?', '#']).next()?;
    // Nuxt lets applications customize the base and build asset directories.
    let (_, filename) = path.rsplit_once("/builds/meta/")?;
    let id = filename.strip_suffix(".json")?;
    (!id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')))
    .then_some(id)
}

/// Match the published manifest shape and filename together. Nuxt's matcher
/// contains route rules, so it only helps identify the artifact here.
pub(super) fn app_manifest<'a>(
    url: Option<&str>,
    value: &'a Value,
) -> Option<(&'a str, &'a [Value])> {
    let expected_id = manifest_id(url?)?;
    let id = value.get("id")?.as_str()?;
    value.get("timestamp")?.as_u64()?;
    value.get("matcher")?.as_object()?;
    let paths = value.get("prerendered")?.as_array()?;
    (id == expected_id && paths.iter().all(Value::is_string)).then_some((id, paths))
}

fn concrete_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains(['?', '#', '\\'])
        && !path.contains(|c: char| c.is_whitespace() || c.is_control())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ExtractorRegistry;
    use webrev_core::SessionId;

    // Generated with Nuxt 4.2.2 by `nuxt generate` on an app with /about and
    // /faq pages. The preloaded JSON is _nuxt/builds/meta/<id>.json.
    const GENERATED: &str = r#"{"id":"c7dd28ca-358b-4a15-b883-60c76c36a271","timestamp":1796212158694,"matcher":{"static":{},"wildcard":{},"dynamic":{}},"prerendered":["/about","/faq"]}"#;
    const URL: &str =
        "https://app.test/base/_nuxt/builds/meta/c7dd28ca-358b-4a15-b883-60c76c36a271.json";

    fn input(url: &str, body: &str) -> ExtractInput {
        ExtractInput::new(
            SessionId::new(),
            Some(url.to_owned()),
            ContentKind::Json,
            body,
        )
    }

    #[test]
    fn generated_manifest_routes_keep_the_manifest_as_provenance() {
        let findings = ExtractorRegistry::with_defaults().run(&input(URL, GENERATED));
        assert_eq!(
            findings
                .iter()
                .map(|finding| finding.kind.clone())
                .collect::<Vec<_>>(),
            [FindingKind::Config, FindingKind::Route, FindingKind::Route]
        );
        assert_eq!(findings[1].value, "/about");
        assert_eq!(findings[2].value, "/faq");
        assert!(findings.iter().all(|finding| {
            finding.provenance.source == Source::Manifest
                && finding.provenance.location.as_deref() == Some(URL)
                && finding.url.is_none()
                && finding.detectors == ["nuxt"]
        }));
    }

    #[test]
    fn matcher_rules_and_invalid_paths_do_not_create_route_findings() {
        let value = r#"{
          "id": "test-build",
          "timestamp": 1,
          "matcher": {"static": {"/redirect": {"redirect": "/destination"}}},
          "prerendered": ["/", "/faq", "/faq", "//other.test", "relative", "/q?x", "/bad\\path"]
        }"#;
        let findings = NuxtExtractor.extract(&input(
            "https://app.test/assets/builds/meta/test-build.json?v=1",
            value,
        ));
        let routes: Vec<_> = findings
            .iter()
            .filter(|finding| finding.kind == FindingKind::Route)
            .map(|finding| finding.value.as_str())
            .collect();
        assert_eq!(routes, ["/", "/faq"]);
    }

    #[test]
    fn unrelated_json_and_unknown_manifest_shapes_are_ignored() {
        for (url, body) in [
            ("https://app.test/asset-manifest.json", GENERATED),
            ("https://app.test/_nuxt/builds/meta/another.json", GENERATED),
            (URL, r#"{"prerendered":["/about"]}"#),
            (
                URL,
                r#"{"id":"c7dd28ca-358b-4a15-b883-60c76c36a271","timestamp":1,"matcher":{},"prerendered":[1]}"#,
            ),
        ] {
            assert_eq!(
                NuxtExtractor.extract(&input(url, body)),
                [] as [webrev_core::Finding; 0]
            );
        }
    }
}
