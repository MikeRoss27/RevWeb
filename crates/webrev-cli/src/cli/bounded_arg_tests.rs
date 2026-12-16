use super::*;
use clap::Parser;

fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(args)
}

#[test]
fn out_of_range_numbers_are_usage_errors() {
    for args in [
        vec![
            "webrev",
            "static",
            "--seed",
            "https://x.test/",
            "--max-pages",
            "0",
        ],
        vec![
            "webrev",
            "static",
            "--seed",
            "https://x.test/",
            "--max-pages",
            "100001",
        ],
        vec![
            "webrev",
            "dynamic",
            "--seed",
            "https://x.test/",
            "--duration-secs",
            "18446744073709551615",
        ],
        vec![
            "webrev",
            "dynamic",
            "--seed",
            "https://x.test/",
            "--duration-secs",
            "3601",
        ],
        vec![
            "webrev",
            "static",
            "--seed",
            "https://x.test/",
            "--max-concurrency",
            "0",
        ],
        vec![
            "webrev",
            "static",
            "--seed",
            "https://x.test/",
            "--delay-max-ms",
            "60001",
        ],
        vec![
            "webrev",
            "static",
            "--seed",
            "https://x.test/",
            "--max-depth",
            "33",
        ],
        vec![
            "webrev",
            "bola",
            "--a-auth",
            "a.json",
            "--b-auth",
            "b.json",
            "--max-requests",
            "3",
        ],
        vec![
            "webrev",
            "ws-replay",
            "--auth",
            "a.json",
            "--max-requests",
            "0",
        ],
    ] {
        let err = parse(&args).err().expect("must be a usage error");
        assert_eq!(err.exit_code(), 2, "{args:?}");
    }
}

#[test]
fn boundary_values_are_accepted() {
    for args in [
        vec![
            "webrev",
            "static",
            "--seed",
            "https://x.test/",
            "--max-pages",
            "1",
        ],
        vec![
            "webrev",
            "static",
            "--seed",
            "https://x.test/",
            "--max-pages",
            "100000",
            "--max-depth",
            "0",
        ],
        vec![
            "webrev",
            "dynamic",
            "--seed",
            "https://x.test/",
            "--duration-secs",
            "0",
        ],
        vec![
            "webrev",
            "dynamic",
            "--seed",
            "https://x.test/",
            "--duration-secs",
            "3600",
        ],
        vec![
            "webrev",
            "static",
            "--seed",
            "https://x.test/",
            "--delay-min-ms",
            "0",
            "--delay-max-ms",
            "60000",
        ],
    ] {
        assert!(parse(&args).is_ok(), "{args:?}");
    }
}

/// ARCH-13: paired flags and enum values are usage errors when
/// malformed, not runtime surprises mid-scan.
#[test]
fn paired_and_enum_args_are_validated_at_parse_time() {
    // --mutate-find without --mutate-replace (and vice versa).
    for args in [
        vec![
            "webrev",
            "ws-replay",
            "--auth",
            "a.json",
            "--mutate-find",
            "101",
        ],
        vec![
            "webrev",
            "ws-replay",
            "--auth",
            "a.json",
            "--mutate-replace",
            "202",
        ],
        vec![
            "webrev",
            "scan",
            "--seed",
            "https://x.test/",
            "--fail-on",
            "banana",
        ],
        vec![
            "webrev",
            "scan",
            "--seed",
            "https://x.test/",
            "--color",
            "sometimes",
        ],
        vec!["webrev", "static", "--seed", "https://x.test/", "--nope"],
    ] {
        let err = parse(&args).err().expect("must be a usage error");
        assert_eq!(err.exit_code(), 2, "{args:?}");
    }
    assert!(parse(&[
        "webrev",
        "ws-replay",
        "--auth",
        "a.json",
        "--mutate-find",
        "101",
        "--mutate-replace",
        "202",
    ])
    .is_ok());
    // BOLA request budget lower bound is inclusive.
    assert!(parse(&[
        "webrev",
        "bola",
        "--a-auth",
        "a.json",
        "--b-auth",
        "b.json",
        "--max-requests",
        "4",
    ])
    .is_ok());
}

#[test]
fn explore_conflicts_with_observation_only() {
    assert!(parse(&[
        "webrev",
        "dynamic",
        "--seed",
        "https://x.test/",
        "--explore",
        "--observation-only",
    ])
    .is_err());
    assert!(parse(&[
        "webrev",
        "dynamic",
        "--seed",
        "https://x.test/",
        "--explore"
    ])
    .is_ok());
}
