//! Embedded curated wordlist core (headers / parameters / paths).
//!
//! Data lives in `wordlists/*.txt` next to this crate's manifest and
//! is compiled in with `include_str!`, parsed lazily on first use.
//! Provenance and licences: `wordlists/manifest.json` and the
//! repository `THIRD_PARTY_LICENSES.md`. Regeneration:
//! `scripts/build_wordlist_core.py`. Only MIT/Apache sources are
//! embedded; Param Miner / Arjun / Kiterunner lists are operator
//! supplied local files at most, never redistributed here.

use std::sync::OnceLock;

/// One curated entry: the name, its impact family and where it came
/// from (`maison`, `seclists`, `samlists`, …). File order is the
/// priority order: maison impact entries first, then upstream order
/// (frequency for `SamLists`/raft, curated order for `SecLists` common).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WordlistEntry {
    pub name: &'static str,
    pub family: &'static str,
    pub provenance: &'static str,
}

const HEADERS: &str = include_str!("../wordlists/headers.txt");
const PARAMS: &str = include_str!("../wordlists/params.txt");
const PATHS: &str = include_str!("../wordlists/paths.txt");
const MANIFEST: &str = include_str!("../wordlists/manifest.json");

fn parse(text: &'static str) -> Vec<WordlistEntry> {
    text.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            let mut parts = line.split('\t');
            Some(WordlistEntry {
                name: parts.next()?,
                family: parts.next()?,
                provenance: parts.next()?,
            })
        })
        .collect()
}

/// Curated header core (~1.2k): maison identity/debug/override/cache
/// names first, then the `SecLists` request-header fields.
#[must_use]
pub fn headers() -> &'static [WordlistEntry] {
    static ENTRIES: OnceLock<Vec<WordlistEntry>> = OnceLock::new();
    ENTRIES.get_or_init(|| parse(HEADERS))
}

/// Curated parameter core (3k): maison impact names first, then the
/// `SamLists` `CommonCrawl` frequency head.
#[must_use]
pub fn params() -> &'static [WordlistEntry] {
    static ENTRIES: OnceLock<Vec<WordlistEntry>> = OnceLock::new();
    ENTRIES.get_or_init(|| parse(PARAMS))
}

/// Curated path core (5k): maison, then `SecLists` common, then the
/// raft-medium directories head.
#[must_use]
pub fn paths() -> &'static [WordlistEntry] {
    static ENTRIES: OnceLock<Vec<WordlistEntry>> = OnceLock::new();
    ENTRIES.get_or_init(|| parse(PATHS))
}

/// Provenance manifest JSON: sources, pinned commits, licences and
/// the SHA-256 of every embedded data file.
#[must_use]
pub fn manifest_json() -> &'static str {
    MANIFEST
}

/// Parse an operator-supplied local wordlist (one name per line,
/// `#` comments and blank lines ignored). Names must pass
/// `validate` ([`is_header_token`] or [`is_param_token`]); anything
/// else is dropped, never sent. Capped so a stray huge file cannot
/// turn into an unbounded probe list — the request budget still
/// applies. Deduplication is exact here; the mining candidate
/// builder applies its own case rule (headers fold case, parameter
/// names do not).
#[must_use]
pub fn parse_user_wordlist(text: &str, validate: fn(&str) -> bool) -> Vec<String> {
    const MAX_USER_ENTRIES: usize = 10_000;
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for line in text.lines() {
        if out.len() >= MAX_USER_ENTRIES {
            break;
        }
        // Tolerate `Name<TAB>anything` and `Name: value` shapes from
        // other tools' exports; only the name is ever used.
        let name = line
            .split(['\t', ':'])
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"');
        if name.is_empty() || name.starts_with('#') || name.len() > 128 {
            continue;
        }
        if !validate(name) {
            continue;
        }
        if seen.insert(name.to_owned()) {
            out.push(name.to_owned());
        }
    }
    out
}

/// HTTP field-name token check (RFC 9110 `token`), shared by the
/// user-wordlist loader and the header-mining candidate filter.
#[must_use]
pub fn is_header_token(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Parameter-name token check, shared by the user-wordlist loader
/// and the param-mining candidate filter. Deliberately narrower
/// than what a query string can carry: a letter/underscore start,
/// then alphanumerics and `_-.[]` (array-style `filter[name]`
/// included), at most 64 bytes. Anything else (`$where`, `a b`,
/// `a&b`, a leading digit) is dropped, never sent.
#[must_use]
pub fn is_param_token(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'[' | b']'))
        && !name.contains("..")
        && !name.ends_with(['-', '.', '['])
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn core_sizes_and_no_duplicates() {
        assert_eq!(headers().len(), 1181);
        assert_eq!(params().len(), 3000);
        assert_eq!(paths().len(), 5000);
        for entries in [headers(), params()] {
            let mut seen = std::collections::BTreeSet::new();
            for e in entries {
                assert!(seen.insert(e.name.to_ascii_lowercase()), "dup {}", e.name);
                assert!(!e.family.is_empty() && !e.provenance.is_empty());
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for e in paths() {
            assert!(seen.insert(e.name), "dup path {}", e.name);
            assert!(!e.name.contains('?') && !e.name.contains(' '));
        }
    }

    #[test]
    fn maison_impact_entries_come_first() {
        assert_eq!(headers()[0].name, "X-Internal-User-Id");
        assert_eq!(headers()[0].provenance, "maison");
        assert!(params().iter().take(10).any(|e| e.name == "debug"));
        assert!(paths().iter().take(20).any(|e| e.name == "admin"));
    }

    #[test]
    fn manifest_hashes_match_embedded_data() {
        let manifest: serde_json::Value = serde_json::from_str(manifest_json()).unwrap();
        let outputs = manifest["outputs"].as_array().unwrap();
        assert_eq!(outputs.len(), 3);
        for (output, text) in outputs.iter().zip([HEADERS, PARAMS, PATHS]) {
            let digest = hex::encode(Sha256::digest(text.as_bytes()));
            assert_eq!(output["sha256"].as_str().unwrap(), digest);
            assert_eq!(
                output["entries"].as_u64().unwrap(),
                text.lines().filter(|l| !l.starts_with('#')).count() as u64
            );
        }
        // Every embedded source is MIT with a copyright line; no
        // Param Miner / Arjun / Kiterunner source may appear.
        let sources = manifest["sources"].as_object().unwrap();
        assert!(!sources.is_empty());
        for (file, source) in sources {
            assert_eq!(source["license"].as_str().unwrap(), "MIT", "{file}");
            assert!(source["copyright"].as_str().unwrap().contains("Copyright"));
            let repo = source["repo"].as_str().unwrap();
            assert!(
                !repo.to_ascii_lowercase().contains("param")
                    && !repo.to_ascii_lowercase().contains("arjun")
                    && !repo.to_ascii_lowercase().contains("kiterunner"),
                "{file}"
            );
        }
    }

    #[test]
    fn user_wordlist_is_validated_and_deduped() {
        let parsed = parse_user_wordlist(
            "# comment\nX-Custom-One\nX-Custom-One\nBad Header\nX-Two: value\n\n",
            is_header_token,
        );
        assert_eq!(parsed, ["X-Custom-One", "X-Two"]);
        // Parameter names are case-sensitive: both spellings survive
        // the loader; the candidate builder decides.
        let parsed = parse_user_wordlist(
            "isAdmin\nisadmin\n$where\na b\nfilter[name]\n",
            is_param_token,
        );
        assert_eq!(parsed, ["isAdmin", "isadmin", "filter[name]"]);
    }

    #[test]
    fn param_tokens_are_narrow() {
        for ok in ["debug", "isAdmin", "_method", "filter[name]", "a.b", "q"] {
            assert!(is_param_token(ok), "{ok}");
        }
        for bad in ["", "1abc", "$where", "a b", "a&b", "a=b", "a..b", "a-", "é"] {
            assert!(!is_param_token(bad), "{bad}");
        }
    }
}
