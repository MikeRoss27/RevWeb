use super::*;

#[test]
fn well_formed_pairs_are_trimmed() {
    let got = parse_pairs(&["X-A :  b:c ".into()], ':', "--header", "x").unwrap();
    assert_eq!(got, vec![("X-A".to_owned(), "b:c".to_owned())]);
}

#[test]
fn argv_credential_flags_are_detected_for_the_warning() {
    let argv =
        |items: &[&str]| argv_carries_credentials(items.iter().map(std::ffi::OsString::from));
    assert!(argv(&["scan", "--header", "X-Api-Key: v"]));
    assert!(argv(&["scan", "--cookie=sid=v"]));
    assert!(argv(&["scan", "--bearer", "tok"]));
    assert!(!argv(&["scan", "--auth-file", "auth.json"]));
    assert!(!argv(&["scan", "--seed", "https://x.test/"]));
}

#[test]
fn malformed_pairs_are_errors_that_do_not_echo_the_value() {
    for (raw, sep) in [
        ("MalformedNoColon", ':'),
        ("nocookiesecret", '='),
        (": v", ':'),
    ] {
        let err = parse_pairs(&[raw.into()], sep, "--x", "shape").unwrap_err();
        let usage = err.downcast_ref::<UsageError>().expect("usage error");
        assert!(!usage.message.contains(raw), "{}", usage.message);
        assert!(usage.hint.is_some());
    }
}
