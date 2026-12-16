use super::*;
use std::io::Write;

fn scope_file(contents: &str) -> tempfile::NamedTempFile {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(contents.as_bytes()).unwrap();
    file
}

#[test]
fn parses_and_normalizes_explicit_host_scope() {
    let file = scope_file(r#"{"include":["Example.COM."],"exclude":["admin.example.com"]}"#);
    let scope = read_scope_file(file.path()).unwrap();
    assert!(scope.allows("https://api.example.com/path"));
    assert!(!scope.allows("https://admin.example.com/path"));
    assert!(!scope.allows("https://example.com.evil.test/path"));
}

#[test]
fn scope_file_requires_nonempty_include_and_rejects_unknown_keys() {
    let missing = scope_file(r#"{"exclude":["private.example.com"]}"#);
    assert!(read_scope_file(missing.path()).is_err());
    let empty = scope_file(r#"{"include":[]}"#);
    assert!(read_scope_file(empty.path()).is_err());
    let typo = scope_file(r#"{"includes":["example.com"]}"#);
    assert!(read_scope_file(typo.path()).is_err());
}

#[test]
fn rejects_url_and_wildcard_scope_entries() {
    let url = scope_file(r#"{"include":["https://example.com"]}"#);
    assert!(read_scope_file(url.path()).is_err());
    let wildcard = scope_file(r#"{"include":["*.example.com"]}"#);
    assert!(read_scope_file(wildcard.path()).is_err());
}

#[test]
fn accepts_cidrs_and_rejects_malformed_networks() {
    let file = scope_file(r#"{"include":["192.0.2.7/24","2001:db8:1::/48"]}"#);
    let scope = read_scope_file(file.path()).unwrap();
    assert!(scope.allows("http://192.0.2.99/"));
    assert!(!scope.allows("http://192.0.3.1/"));
    assert!(scope.allows("http://[2001:db8:1::9]/"));
    let malformed = scope_file(r#"{"include":["192.0.2.0/99"]}"#);
    assert!(read_scope_file(malformed.path()).is_err());
}

#[test]
fn file_and_cli_lists_union_with_exclusions_preserved() {
    let file = scope_file(r#"{"include":["example.com"],"exclude":["admin.example.com"]}"#);
    let scope = merge_scope(
        Some(read_scope_file(file.path()).unwrap()),
        &["api.other.test".into()],
        &["private.other.test".into()],
        &["https://ignored.test/".into()],
    )
    .unwrap();
    assert!(scope.allows("https://www.example.com/"));
    assert!(scope.allows("https://api.other.test/"));
    assert!(!scope.allows("https://admin.example.com/"));
    assert!(!scope.allows("https://private.other.test/"));
    assert!(!scope.allows("https://ignored.test/"));
}

#[test]
fn seed_scope_fallback_remains_when_no_explicit_include_is_given() {
    let scope = merge_scope(None, &[], &[], &["https://seed.example.test/path".into()]).unwrap();
    assert!(scope.allows("https://seed.example.test/"));
    assert!(!scope.allows("https://other.example.test/"));
}
