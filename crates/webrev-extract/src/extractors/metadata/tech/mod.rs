// crates/webrev-extract/src/extractors/metadata/tech/mod.rs
//! A lightweight technology fingerprinter: frameworks, and the SaaS/BaaS/DB
//! backends an app talks to (Supabase, Firebase, Hasura, Cognito, ...).
//!
//! Matching is a single Aho-Corasick pass (ASCII case-insensitive) over the
//! resource URL, its headers and its body. Each hit is a `Technology`
//! finding whose value is `"Name [version] (category)"`, with confidence
//! weighted by signal strength (structural marker / header / corroborating
//! markers vs a bare word mentioned in prose).

use crate::traits::{ContentKind, ExtractInput, Extractor};
use aho_corasick::AhoCorasick;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::OnceLock;
use webrev_core::{Confidence, Finding, FindingKind, Provenance, Source};

mod signatures;
#[cfg(test)]
mod tests;

use signatures::{all, Signature};

/// Every marker of every signature in one Aho-Corasick automaton
/// (PERF-6): the body is scanned once, case-insensitively, without
/// lower-casing a copy of it, instead of ~200 `contains` passes over a
/// full-body lowercase allocation.
struct Automaton {
    ac: AhoCorasick,
    /// Pattern id -> signature index.
    pattern_sig: Vec<usize>,
    /// Pattern id -> marker text.
    pattern_marker: Vec<&'static str>,
    signatures: Vec<&'static Signature>,
}

fn automaton() -> &'static Automaton {
    static AUTOMATON: OnceLock<Automaton> = OnceLock::new();
    AUTOMATON.get_or_init(|| {
        let signatures: Vec<&'static Signature> = all().collect();
        let mut patterns = Vec::new();
        let mut pattern_sig = Vec::new();
        let mut pattern_marker = Vec::new();
        for (index, sig) in signatures.iter().enumerate() {
            for marker in sig.markers {
                patterns.push(*marker);
                pattern_sig.push(index);
                pattern_marker.push(*marker);
            }
        }
        let ac = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(&patterns)
            .expect("static tech markers must build an automaton");
        Automaton {
            ac,
            pattern_sig,
            pattern_marker,
            signatures,
        }
    })
}

/// Signal strength of one marker. Structural markers (paths, header
/// names, `__NEXT_DATA__`-style identifiers, domains) are near-proof;
/// a bare coined word (`supabase`, `hasura`) can be a mere mention in
/// prose, so alone in a body it is only a Low lead — previously every
/// hit was `Confidence::High`. (Severity is unaffected: Technology is
/// always Info; this changes confidence and `--min-confidence`
/// filtering, not `--fail-on`.)
fn marker_strength(marker: &str) -> u8 {
    if marker.bytes().any(|b| !b.is_ascii_alphanumeric()) {
        3
    } else if marker.len() >= 12 {
        2
    } else {
        1
    }
}

#[derive(Default)]
struct Hit {
    score: u8,
    markers: BTreeSet<usize>,
    version: Option<String>,
}

/// Version immediately following a marker match, when the text carries
/// one: `nginx/1.25.4`, `ng-version="17.0.0"`, `/jquery-3.7.1.min.js`,
/// `x-aspnet-version: 4.0.30319`. Requires a dotted number so `/v1`
/// paths and bare years do not become versions.
fn version_after(haystack: &str, end: usize) -> Option<String> {
    let rest = haystack.get(end..end.saturating_add(32).min(haystack.len()))?;
    let rest = rest.trim_start_matches(['/', '@', '-', '_', '=', ':', '\'', '"', ' ']);
    let rest = rest
        .strip_prefix('v')
        .filter(|r| r.starts_with(|c: char| c.is_ascii_digit()))
        .unwrap_or(rest);
    let mut parts = Vec::new();
    let mut rest = rest;
    loop {
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        if digits.is_empty() || digits.len() > 6 {
            break;
        }
        rest = &rest[digits.len()..];
        parts.push(digits);
        if parts.len() == 4 {
            break;
        }
        match rest.strip_prefix('.') {
            Some(after) if after.starts_with(|c: char| c.is_ascii_digit()) => rest = after,
            _ => break,
        }
    }
    (parts.len() >= 2).then(|| parts.join("."))
}

/// Technology fingerprint extractor.
pub struct TechExtractor {
    /// `<meta name="generator" content="...">`, attribute order either way —
    /// catches CMS/site-builder/version strings the static marker table
    /// doesn't enumerate by name (`WordPress` plugins, static-site
    /// generators, page builders, ...).
    meta_generator: Regex,
}

impl TechExtractor {
    /// # Panics
    ///
    /// Never at runtime: the pattern is a constant verified by the
    /// `patterns_compile` unit test.
    #[must_use]
    pub fn new() -> Self {
        Self {
            meta_generator: Regex::new(
                r#"(?i)<meta[^>]*name=["']generator["'][^>]*content=["']([^"']{1,120})["']|<meta[^>]*content=["']([^"']{1,120})["'][^>]*name=["']generator["']"#,
            )
            .expect("constant meta-generator pattern must compile"),
        }
    }
}

impl Default for TechExtractor {
    fn default() -> Self {
        Self::new()
    }
}

impl Extractor for TechExtractor {
    fn name(&self) -> &'static str {
        "tech"
    }

    fn priority(&self) -> u8 {
        55
    }

    fn applies_to(&self, input: &ExtractInput) -> bool {
        matches!(input.kind, ContentKind::Html | ContentKind::JavaScript)
    }

    fn extract(&self, input: &ExtractInput) -> Vec<Finding> {
        let auto = automaton();
        let mut hits: Vec<Hit> = (0..auto.signatures.len()).map(|_| Hit::default()).collect();
        // Headers and URL are operator/server-controlled identity signals
        // (bonus point); the body is page content where a bare word may
        // only be a mention. No haystack is copied or lower-cased: the
        // automaton matches ASCII-case-insensitively in place. (Non-ASCII
        // case folding of markers is not a thing: every marker is ASCII,
        // and the old Unicode `to_lowercase` could only add exotic
        // foldings like 'K' -> 'k' that no marker relies on.)
        let headers = input
            .headers
            .iter()
            .map(|(name, value)| format!("{name}: {value}"))
            .collect::<Vec<_>>()
            .join(" ");
        let url = input.url.as_deref().unwrap_or_default();
        for (haystack, location_bonus) in
            [(headers.as_str(), 1u8), (url, 1), (input.body.as_str(), 0)]
        {
            for m in auto.ac.find_overlapping_iter(haystack) {
                let sig_index = auto.pattern_sig[m.pattern().as_usize()];
                let marker = auto.pattern_marker[m.pattern().as_usize()];
                let hit = &mut hits[sig_index];
                hit.score = hit
                    .score
                    .max(marker_strength(marker).saturating_add(location_bonus));
                hit.markers.insert(m.pattern().as_usize());
                if hit.version.is_none() {
                    hit.version = version_after(haystack, m.end());
                }
            }
        }

        let mut findings = Vec::new();
        for (sig, hit) in auto.signatures.iter().zip(&hits) {
            if hit.markers.is_empty() {
                continue;
            }
            // Two distinct markers corroborate each other.
            let score = hit.score + u8::from(hit.markers.len() >= 2);
            let confidence = match score {
                0 | 1 => Confidence::Low,
                2 => Confidence::Medium,
                _ => Confidence::High,
            };
            let value = match &hit.version {
                Some(version) => format!("{} {} ({})", sig.name, version, sig.category),
                None => format!("{} ({})", sig.name, sig.category),
            };
            findings.push(Finding::new(
                input.session_id,
                FindingKind::Technology,
                None,
                value,
                confidence,
                Provenance::new(Source::Html, input.url.clone()),
            ));
        }

        // `<meta name="generator">` names something (often with a version)
        // that the static marker table may not enumerate at all — a plugin,
        // a static-site generator, a page builder. Lower confidence than a
        // table hit: it's free-form text supplied by the generator itself,
        // not a structural tell.
        if input.kind == ContentKind::Html {
            if let Some(cap) = self.meta_generator.captures(&input.body) {
                if let Some(value) = cap.get(1).or_else(|| cap.get(2)) {
                    let value = value.as_str().trim();
                    if !value.is_empty() {
                        findings.push(Finding::new(
                            input.session_id,
                            FindingKind::Technology,
                            None,
                            format!("{value} (generator)"),
                            Confidence::Medium,
                            Provenance::new(Source::Html, input.url.clone()),
                        ));
                    }
                }
            }
        }

        findings
    }
}
