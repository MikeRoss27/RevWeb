// crates/webrev-cli/src/commands/mod.rs
//! Subcommand handlers. Each is a thin function that builds the mission and
//! drives the appropriate library.

mod active_scan;
mod bola;
mod compare;
mod dynamic_scan;
mod output;
mod report;
mod scan;
mod static_scan;
mod ws_replay;

use crate::cli::{Cli, Command, ScanArgs, SeveritySel};
use serde_json::Value;
#[cfg(feature = "tui")]
use webrev_core::MissionProfile;
use webrev_core::{AuthConfig, EgressPolicy, Mission, OpsecConfig, Scope};
#[cfg(feature = "tui")]
use webrev_tui::TuiOptions;

/// Default attack-surface rows in the scan summary (`--limit`).
pub const SUMMARY_LIMIT: usize = 8;

/// Build the default extractor registry, enabling per-extractor timing when
/// `WEBREV_EXTRACTOR_TIMING=1`.
fn extractor_registry() -> std::sync::Arc<webrev_extract::ExtractorRegistry> {
    let mut registry = webrev_extract::ExtractorRegistry::with_defaults();
    if crate::progress::extractor_timing_enabled() {
        registry.enable_timing();
    }
    std::sync::Arc::new(registry)
}

/// Print the per-extractor timing table on stderr when timing was enabled.
fn note_extractor_timings(registry: &webrev_extract::ExtractorRegistry) {
    use crate::progress::note;
    if let Some(timings) = registry.timings() {
        for line in timings.lines() {
            note!("{line}");
        }
    }
}

/// `--fail-on` tripped: the scan itself succeeded but found something at or
/// above the requested severity. `main` maps this to exit status 3.
#[derive(Debug)]
pub struct FindingsFailure {
    pub count: usize,
    pub threshold: webrev_core::Severity,
}

impl std::fmt::Display for FindingsFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} vulnerability or secret finding(s) at or above {} (--fail-on)",
            self.count,
            self.threshold.tag().trim()
        )
    }
}

impl std::error::Error for FindingsFailure {}

/// A mistake in how the command was invoked (exit status 2), as opposed to a
/// runtime failure (exit status 1). Carries an optional fix-it hint.
#[derive(Debug)]
pub struct UsageError {
    pub message: String,
    pub hint: Option<&'static str>,
}

impl std::fmt::Display for UsageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for UsageError {}

/// The scan ran but coverage is incomplete: a stage failed, nothing could
/// be fetched, or a browser/active pass errored. The (partial) report has
/// already been written. `main` maps this to exit status 4, distinct from
/// a clean scan (0), a runtime failure before any report (1), a usage
/// error (2) and `--fail-on` findings (3), so CI can tell "target clean"
/// from "scan never really ran". Takes precedence over `--fail-on`: an
/// incomplete scan's findings are not a trustworthy gate either way, and
/// the message names both when they coincide.
#[derive(Debug)]
pub struct IncompleteScan {
    pub message: String,
}

impl std::fmt::Display for IncompleteScan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "incomplete coverage: {}", self.message)
    }
}

impl std::error::Error for IncompleteScan {}

/// The operator interrupted the scan (Ctrl-C). A partial report has been
/// written when the design allows it. `main` maps this to exit status
/// 130 (128 + SIGINT), the conventional shell value.
#[derive(Debug)]
pub struct Interrupted;

impl std::fmt::Display for Interrupted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("interrupted; partial report written when possible")
    }
}

impl std::error::Error for Interrupted {}

/// Wire Ctrl-C to a cooperative cancellation token: the first SIGINT
/// cancels `cancel` (stages/passes wind down and the caller writes a
/// partial report, then exits 130). Shared by every scanning command so
/// the behaviour cannot drift between them.
pub(super) fn cancel_on_ctrl_c(cancel: &tokio_util::sync::CancellationToken) {
    let cancel = cancel.clone();
    tokio::spawn(async move {
        cancel_when(tokio::signal::ctrl_c(), &cancel).await;
    });
}

/// The testable core of [`cancel_on_ctrl_c`]: cancel `cancel` when
/// `signal` resolves successfully.
async fn cancel_when(
    signal: impl std::future::Future<Output = std::io::Result<()>>,
    cancel: &tokio_util::sync::CancellationToken,
) {
    if signal.await.is_ok() && !cancel.is_cancelled() {
        eprintln!("interrupted; finishing current work and writing a partial report");
        cancel.cancel();
    }
}

/// Decide the final result of a scan command from its outcome flags, in
/// precedence order: interrupted (130) > incomplete (4) > `--fail-on`
/// findings (3) > ok (0).
pub(super) fn scan_outcome(
    report: &webrev_report::SessionReport,
    fail_on: Option<SeveritySel>,
    incomplete: Option<String>,
    interrupted: bool,
) -> anyhow::Result<()> {
    if interrupted {
        return Err(Interrupted.into());
    }
    if let Some(message) = incomplete {
        // Name the findings gate too when it would also have tripped.
        let message = match check_fail_on(report, fail_on) {
            Err(findings) => format!("{message}; also {findings}"),
            Ok(()) => message,
        };
        return Err(IncompleteScan { message }.into());
    }
    check_fail_on(report, fail_on)
}

/// Exit-4 reason when an active/BOLA/WS pass made no request at all
/// (zero budget, every target refused, no eligible candidate): the
/// pass never really ran, so a clean exit would read as "nothing
/// found". A pass that made requests but has incomplete coverage
/// keeps its coverage finding and normal outcome.
pub(super) fn no_requests_reason(findings: &[webrev_core::Finding], pass: &str) -> Option<String> {
    findings
        .iter()
        .filter_map(|finding| finding.coverage.as_deref())
        .any(|coverage| coverage.requests == 0)
        .then(|| format!("{pass} pass made no requests"))
}

fn usage(message: impl Into<String>, hint: Option<&'static str>) -> anyhow::Error {
    UsageError {
        message: message.into(),
        hint,
    }
    .into()
}

fn severity_of(sel: SeveritySel) -> webrev_core::Severity {
    use webrev_core::Severity;
    match sel {
        SeveritySel::Info => Severity::Info,
        SeveritySel::Low => Severity::Low,
        SeveritySel::Medium => Severity::Medium,
        SeveritySel::High => Severity::High,
        SeveritySel::Critical => Severity::Critical,
    }
}

/// Apply `--fail-on` to a finished report.
fn check_fail_on(
    report: &webrev_report::SessionReport,
    fail_on: Option<SeveritySel>,
) -> anyhow::Result<()> {
    let Some(sel) = fail_on else {
        return Ok(());
    };
    let threshold = severity_of(sel);
    let count = output::count_at_least(report, threshold);
    if count > 0 {
        return Err(FindingsFailure { count, threshold }.into());
    }
    Ok(())
}

/// One line on stderr when a raw report lands on disk: it holds whatever the
/// scan captured, credentials included, so it is confidential until masked.
fn warn_if_raw(redact: bool) {
    // A security warning: never muted by --quiet.
    if !redact {
        eprintln!(
            "warning: the report is raw and holds captured credentials; keep it private or re-export with --redact before sharing"
        );
    }
}

/// Export a standalone scan while its session is still in memory.
/// Returns the report so the caller can apply exit-status policy
/// ([`scan_outcome`]) after the report is safely on disk/stdout.
fn write_session_report(
    mission: &Mission,
    storage: &dyn webrev_storage::Storage,
    args: &ScanArgs,
    interrupted: bool,
) -> anyhow::Result<webrev_report::SessionReport> {
    let (path, redact) = (args.report.as_path(), args.redact);
    let findings = storage.findings_by_session(mission.id)?;
    let endpoints = storage.endpoints_by_session(mission.id)?;
    let report = webrev_report::SessionReport::build(mission.clone(), findings, endpoints);
    if path == std::path::Path::new("-") {
        report::write_stdout(&report.export_json(redact)?)?;
    } else {
        output::show(&report, output::ShowOpts::from_args(args, interrupted))?;
        report::write_file(path, &report.export_json(redact)?)?;
        crate::progress::note!("report written to {}", path.display());
        warn_if_raw(redact);
    }
    Ok(report)
}

/// Resolve the seed list: explicit `--seed` values, plus stdin (one URL per
/// line) when `--stdin` is set or no seeds were given and stdin is piped. This
/// lets webrev sit at the end of a recon pipeline
/// (`subfinder -d x.com | httpx | webrev static`).
fn resolve_seeds(args: &ScanArgs) -> anyhow::Result<Vec<String>> {
    use std::io::{BufRead, IsTerminal};

    let mut seeds = args.seeds.clone();
    let want_stdin = args.stdin || (seeds.is_empty() && !std::io::stdin().is_terminal());
    if want_stdin {
        for line in std::io::stdin().lock().lines() {
            let line = line?;
            let url = line.trim();
            if !url.is_empty() && !url.starts_with('#') {
                seeds.push(url.to_owned());
            }
        }
    }

    // De-duplicate while preserving first-seen order.
    let mut seen = std::collections::HashSet::new();
    seeds.retain(|s| seen.insert(s.clone()));

    if seeds.is_empty() {
        return Err(usage(
            "no seeds: no target URL was given",
            Some("pass --seed <URL> (repeatable), or pipe URLs in: echo https://app.example.com/ | webrev scan"),
        ));
    }
    Ok(seeds)
}

/// Translate shared scan arguments into a mission and its opsec config.
/// When no explicit scope is given, the seeds' own hosts become the scope.
fn build_mission(args: &ScanArgs) -> anyhow::Result<(Mission, OpsecConfig)> {
    let seeds = resolve_seeds(args)?;
    let file_scope = args
        .scope_file
        .as_deref()
        .map(read_scope_file)
        .transpose()?;
    let scope = merge_scope(file_scope, &args.scope, &args.exclude, &seeds)?;
    let mission = Mission::new(args.name.clone(), scope, seeds.clone());
    let auth = build_auth(args)?;
    if argv_carries_credentials(std::env::args_os().skip(1)) {
        eprintln!(
            "warning: credentials passed on the command line are visible in the process list              and CI logs; prefer --auth-file or WEBREV_BEARER"
        );
    }
    let opsec = OpsecConfig {
        egress: EgressPolicy {
            proxy: args.proxy.clone(),
            allow_direct: true,
        },
        delay_min_ms: args.delay_min_ms,
        delay_max_ms: args.delay_max_ms,
        max_pages: args.max_pages,
        max_depth: args.max_depth,
        max_body_bytes: args.max_body_bytes,
        max_concurrency: args.max_concurrency.max(1),
        auth,
        // Credentials ride only to the exact origins the operator seeded.
        auth_origins: webrev_core::auth_origins_from_seeds(&seeds),
        active: webrev_core::ActiveLimits {
            max_requests: args.max_active_requests,
            allow_timing_probes: args.allow_timing_probes,
            ..webrev_core::ActiveLimits::default()
        },
        crawler_strategy: args.crawler_strategy.into(),
        known_files: args.known_files,
        max_asset_depth: args.max_asset_depth,
        ..OpsecConfig::default()
    };
    Ok((mission, opsec))
}

/// Merge `--auth-file` (the safer credential source) with argv/env values:
/// file entries first, argv headers/cookies appended, argv/env bearer wins.
/// The result is validated fail-closed before any scan starts.
fn build_auth(args: &ScanArgs) -> anyhow::Result<AuthConfig> {
    let mut auth = match &args.auth_file {
        Some(path) => {
            let bytes = std::fs::read(path)
                .map_err(|e| anyhow::anyhow!("reading auth file {}: {e}", path.display()))?;
            serde_json::from_slice::<AuthConfig>(&bytes)
                .map_err(|e| anyhow::anyhow!("parsing auth file {}: {e}", path.display()))?
        }
        None => AuthConfig::default(),
    };
    auth.headers.extend(parse_pairs(
        &args.headers,
        ':',
        "--header",
        "\"Name: Value\"",
    )?);
    auth.cookies
        .extend(parse_pairs(&args.cookies, '=', "--cookie", "name=value")?);
    if args.bearer.is_some() {
        auth.bearer.clone_from(&args.bearer);
    }
    auth.validate()?;
    Ok(auth)
}

/// Whether the process argv itself carries a credential flag (as opposed to
/// `WEBREV_BEARER`/`--auth-file`, which do not leak through `ps`).
fn argv_carries_credentials(args: impl Iterator<Item = std::ffi::OsString>) -> bool {
    args.filter_map(|arg| arg.into_string().ok()).any(|arg| {
        ["--header", "--cookie", "--bearer"]
            .iter()
            .any(|flag| arg == *flag || arg.starts_with(&format!("{flag}=")))
    })
}

/// Split `--header`/`--cookie` values on `sep`. A value without the separator
/// is an error rather than dropped, and its content is not echoed because it
/// may be a credential.
fn parse_pairs(
    raw: &[String],
    sep: char,
    flag: &str,
    shape: &str,
) -> anyhow::Result<Vec<(String, String)>> {
    raw.iter()
        .enumerate()
        .map(|(i, item)| match item.split_once(sep) {
            Some((k, v)) if !k.trim().is_empty() => Ok((k.trim().to_owned(), v.trim().to_owned())),
            _ => Err(usage(
                format!(
                    "malformed {flag} value #{} (expected {shape}); it would be ignored and the scan would run without it",
                    i + 1
                ),
                Some(example_hint(sep)),
            )),
        })
        .collect()
}

fn example_hint(sep: char) -> &'static str {
    if sep == ':' {
        "write it as \"Name: value\", for example --header \"X-Api-Key: value\""
    } else {
        "write it as name=value, for example --cookie session=value"
    }
}

fn merge_scope(
    file_scope: Option<Scope>,
    cli_include: &[String],
    cli_exclude: &[String],
    seeds: &[String],
) -> anyhow::Result<Scope> {
    let mut include = file_scope
        .as_ref()
        .map_or_else(Vec::new, |scope| scope.include.clone());
    include.extend(normalize_scope_hosts(cli_include)?);
    let include = if include.is_empty() {
        seeds.iter().filter_map(|s| Scope::host_of(s)).collect()
    } else {
        include
    };
    let mut exclude = file_scope.map_or_else(Vec::new, |scope| scope.exclude);
    exclude.extend(normalize_scope_hosts(cli_exclude)?);
    Ok(Scope::new(include, exclude))
}

/// Read an explicit host-suffix allow/deny list. JSON is used here because it
/// is already a workspace dependency and makes malformed or ambiguous YAML
/// parsing unnecessary.
fn read_scope_file(path: &std::path::Path) -> anyhow::Result<Scope> {
    let bytes = std::fs::read(path)
        .map_err(|error| anyhow::anyhow!("reading scope file {}: {error}", path.display()))?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|error| {
        anyhow::anyhow!("parsing scope file {} as JSON: {error}", path.display())
    })?;
    let object = value
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("scope file must be a JSON object"))?;
    for key in object.keys() {
        if key != "include" && key != "exclude" {
            anyhow::bail!("unknown scope file key {key:?}; expected include or exclude");
        }
    }
    let parse_hosts = |key: &str, required: bool| -> anyhow::Result<Vec<String>> {
        let Some(value) = object.get(key) else {
            if required {
                anyhow::bail!("scope file requires a non-empty `include` array");
            }
            return Ok(Vec::new());
        };
        let array = value.as_array().ok_or_else(|| {
            anyhow::anyhow!("scope file `{key}` must be an array of host strings")
        })?;
        let hosts = array
            .iter()
            .map(|entry| {
                entry.as_str().ok_or_else(|| {
                    anyhow::anyhow!("scope file `{key}` entries must be host strings")
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        normalize_scope_hosts(&hosts)
    };
    let include = parse_hosts("include", true)?;
    if include.is_empty() {
        anyhow::bail!("scope file requires a non-empty `include` array");
    }
    let exclude = parse_hosts("exclude", false)?;
    Ok(Scope::new(include, exclude))
}

fn normalize_scope_hosts(hosts: &[impl AsRef<str>]) -> anyhow::Result<Vec<String>> {
    hosts
        .iter()
        .map(|entry| {
            let host = entry.as_ref();
            if let Ok(network) = host.parse::<ipnet::IpNet>() {
                return Ok(network.to_string());
            }
            if let Ok(address) = host.parse::<std::net::IpAddr>() {
                return Ok(address.to_string());
            }
            validate_scope_host(host)?;
            Ok(host.trim_end_matches('.').to_ascii_lowercase())
        })
        .collect()
}

fn validate_scope_host(host: &str) -> anyhow::Result<()> {
    if host.is_empty()
        || host.trim() != host
        || host
            .chars()
            .any(|c| matches!(c, '/' | '?' | '#' | '@' | '*'))
        || host.contains("://")
    {
        return Err(usage(
            format!("invalid scope host {host:?}"),
            Some("use a bare hostname or IP literal, e.g. --scope example.com"),
        ));
    }
    let domain = host.strip_suffix('.').unwrap_or(host);
    let valid = domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        });
    if !valid {
        return Err(usage(
            format!("invalid scope host {host:?}"),
            Some("use a bare hostname or IP literal, e.g. --scope example.com"),
        ));
    }
    Ok(())
}

/// Dispatch the parsed CLI to its handler.
pub async fn dispatch(cli: Cli) -> anyhow::Result<()> {
    match cli.command {
        Command::Scan(args) => scan::run(args).await,
        Command::Static(args) => static_scan::run(args).await,
        Command::Dynamic(args) => dynamic_scan::run(args).await,
        Command::Active(args) => active_scan::run(args).await,
        Command::Report(args) => report::run(args),
        Command::Compare(args) => compare::run(args),
        Command::Bola(args) => bola::run(args).await,
        Command::WsReplay(args) => Box::pin(ws_replay::run(args)).await,
        Command::Completions { shell } => {
            use clap::CommandFactory;
            clap_complete::generate(shell, &mut Cli::command(), "webrev", &mut std::io::stdout());
            Ok(())
        }
        Command::Tui(args) => {
            #[cfg(not(feature = "tui"))]
            {
                let _ = args;
                return Err(usage(
                    "the TUI is not compiled into this build",
                    Some("rebuild with default features (or --features tui) to use `webrev tui`"),
                ));
            }
            #[cfg(feature = "tui")]
            {
                if args.observation_only {
                    return Err(usage(
                    "--observation-only is supported by dynamic and scan --dynamic; TUI browser exploration does not support this policy",
                    Some("use `webrev dynamic --observation-only`"),
                ));
                }
                let explore = args.explore;
                let (mission, opsec) = build_mission(&args)?;
                webrev_tui::run(TuiOptions {
                    profile: MissionProfile::new(mission, opsec),
                    report_path: args.report,
                    redact_report: args.redact,
                    explore,
                    dom_invader: dynamic_scan::dom_invader_choice(
                        args.dom_invader,
                        args.no_dom_invader,
                    ),
                    duration_secs: args.duration_secs,
                })
                .await
            }
        }
    }
}

#[cfg(test)]
mod pair_tests {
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
}

#[cfg(test)]
mod scope_file_tests {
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
        let scope =
            merge_scope(None, &[], &[], &["https://seed.example.test/path".into()]).unwrap();
        assert!(scope.allows("https://seed.example.test/"));
        assert!(!scope.allows("https://other.example.test/"));
    }
}

#[cfg(test)]
mod cancel_tests {
    use super::*;

    #[tokio::test]
    async fn cancel_when_signal_resolves() {
        let cancel = tokio_util::sync::CancellationToken::new();
        cancel_when(async { Ok(()) }, &cancel).await;
        assert!(cancel.is_cancelled());
    }

    #[tokio::test]
    async fn failed_signal_does_not_cancel() {
        let cancel = tokio_util::sync::CancellationToken::new();
        cancel_when(async { Err(std::io::Error::other("no signal")) }, &cancel).await;
        assert!(!cancel.is_cancelled());
    }

    #[test]
    fn outcome_precedence_is_interrupted_then_incomplete_then_findings() {
        let mission = Mission::new(
            "t",
            Scope::new(vec!["x.test".into()], vec![]),
            vec!["https://x.test/".into()],
        );
        let report = webrev_report::SessionReport::build(mission, Vec::new(), Vec::new());
        assert!(scan_outcome(&report, None, None, false).is_ok());
        let err = scan_outcome(&report, None, Some("fetch failed".into()), false).unwrap_err();
        assert!(err.downcast_ref::<IncompleteScan>().is_some());
        let err = scan_outcome(&report, None, Some("fetch failed".into()), true).unwrap_err();
        assert!(err.downcast_ref::<Interrupted>().is_some());
    }
}
