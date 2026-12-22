// crates/webrev-cli/src/cli.rs
//! Command-line surface (clap derive + `WEBREV_` environment variables).

mod scan_args;

pub use scan_args::{ScanAllArgs, ScanArgs};

use crate::progress::ProgressArg;
use clap::builder::styling::{Color, RgbColor, Style, Styles};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

/// `--help` colors: orange headings, cream literals, stone placeholders.
/// clap drops them automatically for pipes and `NO_COLOR`.
const STYLES: Styles = Styles::styled()
    .header(
        Style::new()
            .bold()
            .fg_color(Some(Color::Rgb(RgbColor(229, 101, 63)))),
    )
    .usage(
        Style::new()
            .bold()
            .fg_color(Some(Color::Rgb(RgbColor(229, 101, 63)))),
    )
    .literal(
        Style::new()
            .bold()
            .fg_color(Some(Color::Rgb(RgbColor(250, 244, 232)))),
    )
    .placeholder(Style::new().fg_color(Some(Color::Rgb(RgbColor(163, 154, 146)))));

/// Bounded numeric argument parsers. Unbounded values used to reach
/// `Duration`/`Instant` arithmetic (overflow panic on a huge
/// `--duration-secs`) or silently produce an empty successful scan
/// (`--max-pages 0`); out-of-range input is now a clap usage error
/// (exit 2) naming the accepted range. Bounds are generous operational
/// ceilings, not tuning advice.
macro_rules! bounded_parser {
    ($name:ident, $ty:ty, $min:expr, $max:expr) => {
        fn $name(value: &str) -> Result<$ty, String> {
            let parsed: $ty = value
                .parse()
                .map_err(|_| format!("{value:?} is not a valid number"))?;
            if ($min..=$max).contains(&parsed) {
                Ok(parsed)
            } else {
                Err(format!("must be between {} and {}", $min, $max))
            }
        }
    };
}
bounded_parser!(parse_delay_ms, u64, 0, 60_000);
bounded_parser!(parse_duration_secs, u64, 0, 3_600);
bounded_parser!(parse_max_pages, usize, 1, 100_000);
bounded_parser!(parse_max_body_bytes, usize, 1, 1_073_741_824);
// 0 is a legitimate zero budget: coverage evidence records it as exhausted.
bounded_parser!(parse_max_active_requests, usize, 0, 100_000);
bounded_parser!(parse_max_depth, usize, 0, 32);
bounded_parser!(parse_max_concurrency, usize, 1, 256);
bounded_parser!(parse_limit, usize, 0, 100_000);
bounded_parser!(parse_bola_max_requests, usize, 4, 100_000);
bounded_parser!(parse_ws_max_requests, usize, 1, 10_000);
bounded_parser!(parse_header_mining_candidates, usize, 1, 5_000);

/// Worked examples, shown at the bottom of `webrev --help`.
const EXAMPLES: &str = "\
EXAMPLES:
  # Web security assessment: static + dynamic + active, then report
  webrev scan --seed https://app.example.com/ --dynamic --active

  # Static inspection: crawl, extract, and write a report
  webrev scan --seed https://app.example.com/

  # One-shot including a dynamic (headless Chromium) pass
  webrev scan --seed https://app.example.com/ --dynamic

  # Add light active probing (headers, CORS, open redirect, fuzzing, IDOR)
  webrev scan --seed https://app.example.com/ --active

  # Authenticated, behind a login, through an intercepting proxy
  webrev scan --seed https://app.example.com/ \\
    --cookie \"session=…\" --header \"X-Env: staging\" --proxy http://127.0.0.1:8080

  # Sit at the end of a recon pipeline (seeds on stdin)
  subfinder -d example.com | httpx | webrev scan

  # Interactive TUI (auto-runs a static scan; press ? for keys)
  webrev tui --seed https://app.example.com/

  # Convert the JSON report to the concrete URLs (real ids and query strings)
  # for ffuf/nuclei; `--format urls` lists route templates instead
  webrev report --format urls-exact | ffuf -u FUZZ -w -

  # Cross-account GET object checks with two test account profiles
  webrev bola --seed https://app.example.com/ --a-auth account-a.json --b-auth account-b.json

  # Replay captured WebSocket frames from a dynamic report (reproducibility)
  webrev ws-replay --report webrev-dynamic.json --auth account-a.json

  # Same, mutating an id and comparing against a second account (IDOR-style)
  webrev ws-replay --report webrev-dynamic.json --auth account-a.json --b-auth account-b.json \\
    --mutate-find 101 --mutate-replace 202";

/// `webrev` — a web security analysis and testing toolkit.
#[derive(Parser)]
#[command(
    name = "webrev",
    version,
    styles = STYLES,
    about = "webrev · web security toolkit",
    long_about = "webrev — investigate web applications with static code inspection, dynamic \
                  browser analysis and scoped active security probes.\n\nExtract APIs, secrets \
                  and technology fingerprints; inspect HTTP/WebSocket traffic; probe access \
                  controls, CORS, redirects and injection signals.\n\nUse only against targets \
                  you are explicitly authorized to test.",
    after_help = "Run `webrev <COMMAND> --help` for examples, `webrev completions <SHELL>` for tab completion.",
    after_long_help = EXAMPLES
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
    /// Suppress the startup banner.
    #[arg(long, global = true, help_heading = "Global options")]
    pub no_banner: bool,
    /// When to use color: `auto` honours NO_COLOR, CLICOLOR(_FORCE) and TTY detection.
    #[arg(long, global = true, help_heading = "Global options", value_enum, default_value_t = ColorArg::Auto, value_name = "WHEN")]
    pub color: ColorArg,
    /// Suppress progress and status lines on stderr (data on stdout is unaffected).
    #[arg(short, long, global = true, help_heading = "Global options")]
    pub quiet: bool,
    /// Progress display on stderr: `auto` draws one in-place line on a terminal and
    /// plain lines elsewhere; `json` emits one JSON object per line.
    #[arg(long, global = true, help_heading = "Global options", value_enum, default_value_t = ProgressArg::Auto, value_name = "MODE")]
    pub progress: ProgressArg,
}

/// `--color` values.
#[derive(Clone, Copy, ValueEnum)]
pub enum ColorArg {
    Auto,
    Always,
    Never,
}

impl From<ColorArg> for webrev_core::color::ColorChoice {
    fn from(arg: ColorArg) -> Self {
        match arg {
            ColorArg::Auto => Self::Auto,
            ColorArg::Always => Self::Always,
            ColorArg::Never => Self::Never,
        }
    }
}

/// `--crawler-strategy` values. See `webrev_core::CrawlerStrategy` for what
/// each one actually does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum CrawlerStrategyArg {
    Bfs,
    BestFirst,
}

impl From<CrawlerStrategyArg> for webrev_core::CrawlerStrategy {
    fn from(arg: CrawlerStrategyArg) -> Self {
        match arg {
            CrawlerStrategyArg::Bfs => Self::Bfs,
            CrawlerStrategyArg::BestFirst => Self::BestFirst,
        }
    }
}

#[derive(Subcommand)]
pub enum Command {
    /// Analyze and test an application: static, optionally + dynamic/active, then report.
    #[command(after_long_help = "\
EXAMPLES:
  webrev scan --seed https://app.example.com/
  webrev scan --seed https://app.example.com/ --dynamic --active --fail-on high
  subfinder -d example.com | httpx | webrev scan --report -
  webrev scan --seed https://app.example.com/ --all --progress json 2>progress.jsonl

EXIT STATUS:
  0 ok   1 runtime error   2 usage error   3 --fail-on threshold reached
  4 incomplete coverage (stage error / nothing fetched; report still written)
  130 interrupted (Ctrl-C; partial report written when possible)")]
    Scan(ScanAllArgs),
    /// Static analysis: fetch seeds + their scripts and extract endpoints.
    #[command(after_long_help = "\
EXAMPLES:
  webrev static --seed https://app.example.com/ --max-pages 100
  webrev static --seed https://app.example.com/ --report - | jq '.findings | length'

EXIT STATUS:
  0 ok   1 runtime error   2 usage error   3 --fail-on threshold reached
  4 incomplete coverage (stage error / nothing fetched; report still written)
  130 interrupted (Ctrl-C; partial report written)")]
    Static(ScanArgs),
    /// Dynamic analysis: drive headless Chromium and capture live calls.
    #[command(after_long_help = "\
EXAMPLES:
  webrev dynamic --seed https://app.example.com/ --duration-secs 15
  webrev dynamic --seed https://app.example.com/ --observation-only

EXIT STATUS:
  0 ok   1 runtime error   2 usage error   3 --fail-on threshold reached
  4 incomplete coverage (browser pass failed / no seed visited; partial report written)
  130 interrupted (Ctrl-C; partial report written)")]
    Dynamic(ScanArgs),
    /// Active analysis: lightweight, opt-in vulnerability probing (security
    /// headers, CORS, cookie flags, sensitive-file exposure, open redirect,
    /// parameter fuzzing, IDOR-lite) against discovered endpoints. Sends
    /// abnormal traffic — authorized targets only.
    #[command(after_long_help = "\
EXAMPLES:
  webrev active --seed https://app.example.com/ --max-active-requests 100
  webrev scan --seed https://app.example.com/ --active   # probe everything discovered

EXIT STATUS:
  0 ok   1 runtime error   2 usage error   3 --fail-on threshold reached
  4 incomplete coverage (no active request sent; report still written)
  130 interrupted (Ctrl-C; partial report written)")]
    Active(ScanArgs),
    /// Launch the interactive terminal UI.
    #[command(after_long_help = "\
EXAMPLES:
  webrev tui --seed https://app.example.com/")]
    Tui(ScanArgs),
    /// Convert or filter an existing JSON report.
    #[command(after_long_help = "\
EXAMPLES:
  webrev report --format text
  webrev report --format urls-exact | ffuf -u FUZZ -w -
  webrev report --min-severity high --format jsonl | jq .")]
    Report(ReportArgs),
    /// Compare stack, API, and secret fingerprints across target reports to
    /// spot infrastructure reuse in a multi-target engagement.
    #[command(after_long_help = "\
EXAMPLES:
  webrev compare --input a.json --input b.json --output diff.json")]
    Compare(CompareArgs),
    /// Compare object access across two captured test accounts.
    #[command(after_long_help = "\
EXAMPLES:
  webrev bola --seed https://app.example.com/ --a-auth a.json --b-auth b.json

EXIT STATUS:
  0 ok   1 runtime error   2 usage error
  4 incomplete coverage (no request sent; report still written)
  130 interrupted (Ctrl-C; partial report written)")]
    Bola(BolaArgs),
    /// Replay or mutate a captured WebSocket frame (reproducibility check,
    /// or a cross-account IDOR-style comparison with --b-auth). Opens live
    /// connections to the captured socket URL — authorized targets only.
    #[command(after_long_help = "\
EXIT STATUS:
  0 ok   1 runtime error   2 usage error
  4 incomplete coverage (no frame replayed; report still written)
  130 interrupted (Ctrl-C; partial report written)")]
    WsReplay(WsReplayArgs),
    /// Print a shell completion script (bash, zsh, fish, elvish, powershell).
    #[command(after_long_help = "\
EXAMPLES:
  webrev completions bash > ~/.local/share/bash-completion/completions/webrev
  webrev completions zsh > ~/.zfunc/_webrev")]
    Completions {
        /// Shell to generate the script for.
        shell: clap_complete::Shell,
    },
}

/// Output serialization for `report`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum Format {
    /// Human-readable triage: vulnerabilities, secrets, technologies and surface.
    Text,
    /// Full pretty JSON document (default).
    Json,
    /// One finding per line (JSON Lines) — stream into jq.
    Jsonl,
    /// Bare endpoint URLs, one per line — pipe into ffuf/httpx/nuclei.
    Urls,
    /// Concrete URLs as discovered (real ids and query strings), one per line.
    UrlsExact,
    /// `METHOD URL` per line, from the concrete URLs.
    Requests,
    /// Findings as a CSV table.
    Csv,
    /// Reconstructed OpenAPI 3.1 spec of the discovered surface.
    #[value(name = "openapi")]
    OpenApi,
    /// Observed endpoint, component, and parameter relationships in Graphviz DOT.
    Dot,
    /// Observed endpoint, component, and parameter relationships in GraphML.
    #[value(name = "graphml")]
    GraphMl,
}

impl From<Format> for webrev_report::ReportFormat {
    fn from(format: Format) -> Self {
        match format {
            Format::Text => Self::Text,
            Format::Json => Self::Json,
            Format::Jsonl => Self::Jsonl,
            Format::Urls => Self::Urls,
            Format::UrlsExact => Self::UrlsExact,
            Format::Requests => Self::Requests,
            Format::Csv => Self::Csv,
            Format::OpenApi => Self::OpenApi,
            Format::Dot => Self::Dot,
            Format::GraphMl => Self::GraphMl,
        }
    }
}

/// Endpoint scope selector for `report`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum ScopeSel {
    /// Both internal and external.
    All,
    /// Only in-scope (target) endpoints.
    Internal,
    /// Only third-party endpoints.
    External,
}

/// Minimum confidence selector for `report`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum ConfidenceSel {
    Low,
    Medium,
    High,
}

/// Minimum severity selector for `report`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum SeveritySel {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Arguments for the `report` subcommand.
#[derive(Args)]
pub struct ReportArgs {
    /// JSON report to convert or filter.
    #[arg(long, default_value = "webrev-report.json")]
    pub input: PathBuf,
    /// Output file; prints to stdout when omitted.
    #[arg(long)]
    pub output: Option<PathBuf>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Json)]
    pub format: Format,
    /// Restrict endpoint output to a scope.
    #[arg(long, value_enum, default_value_t = ScopeSel::All)]
    pub scope: ScopeSel,
    /// Drop findings below this confidence.
    #[arg(long = "min-confidence", value_enum, default_value_t = ConfidenceSel::Low)]
    pub min_confidence: ConfidenceSel,
    /// Drop findings below this severity (jsonl/csv are ranked by severity).
    #[arg(long = "min-severity", value_enum, default_value_t = SeveritySel::Info)]
    pub min_severity: SeveritySel,
    /// Mask credentials in the converted output (raw by default). Cannot
    /// restore values from a report that was already masked.
    #[arg(long, env = "WEBREV_REPORT_REDACT", action = clap::ArgAction::SetTrue, value_parser = clap::builder::BoolishValueParser::new())]
    pub redact: bool,
}

/// Compare two or more completed JSON scan reports.
#[derive(Args)]
pub struct CompareArgs {
    /// JSON report to compare (repeat for each target).
    #[arg(long = "input", required = true, value_name = "PATH")]
    pub inputs: Vec<PathBuf>,
    /// Write the comparison to a file instead of stdout.
    #[arg(long)]
    pub output: Option<PathBuf>,
    /// Output format: machine-readable JSON, or a short human triage line
    /// per matched pair (tier first, since that is the honest summary).
    #[arg(long, value_enum, default_value_t = CompareFormat::Json)]
    pub format: CompareFormat,
}

/// Output serialization for `compare`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum CompareFormat {
    /// Full `TargetMatch` list as pretty JSON (default).
    Json,
    /// One triage line per matched pair.
    Text,
}

/// Read-only cross-account object access checks from two scan reports.
#[derive(Args)]
pub struct BolaArgs {
    /// JSON report captured while signed in as account A (alternative to --seed).
    #[arg(long)]
    pub a_report: Option<PathBuf>,
    /// JSON report captured while signed in as account B (alternative to --seed).
    #[arg(long)]
    pub b_report: Option<PathBuf>,
    /// Scan this URL under both accounts before comparing captured requests.
    #[arg(long = "seed", value_name = "URL")]
    pub seeds: Vec<String>,
    /// In-scope host suffix (repeatable). With `--seed` it bounds browser
    /// capture (defaults to seed hosts); with reports it is the explicit
    /// authorization the report scope is intersected with.
    #[arg(long = "scope", value_name = "HOST")]
    pub scope: Vec<String>,
    /// Trust the scope recorded inside the input reports instead of passing
    /// `--scope`. Only for reports you produced yourself: a forged report
    /// otherwise defines its own scope and could direct account credentials
    /// at a third party.
    #[arg(long = "trust-report-scope")]
    pub trust_report_scope: bool,
    /// JSON AuthConfig for account A (headers, cookies, bearer).
    #[arg(long)]
    pub a_auth: PathBuf,
    /// JSON AuthConfig for account B (headers, cookies, bearer).
    #[arg(long)]
    pub b_auth: PathBuf,
    /// Result report path, or '-' for stdout.
    #[arg(long, default_value = "webrev-bola.json")]
    pub output: PathBuf,
    /// Shared request budget for all four-way comparisons.
    #[arg(long, default_value_t = 60, value_parser = parse_bola_max_requests)]
    pub max_requests: usize,
    /// Optional egress proxy.
    #[arg(long)]
    pub proxy: Option<String>,
    /// Browser dwell time per seed and account, in seconds.
    #[arg(long, default_value_t = 8, value_parser = parse_duration_secs)]
    pub duration_secs: u64,
    /// Mask credentials in the result report (raw by default, so the object
    /// ids and evidence of a finding stay usable).
    #[arg(long, env = "WEBREV_REPORT_REDACT", action = clap::ArgAction::SetTrue, value_parser = clap::builder::BoolishValueParser::new())]
    pub redact: bool,
    /// Opt in to driven browser exploration during the `--seed` capture
    /// pass. Capture runs authenticated, so it is observation-only by
    /// default; exploration captures more surface but clicks can fire
    /// state-changing requests.
    #[arg(long)]
    pub explore: bool,
}

/// Replay or bounded-mutation test of captured WebSocket frames.
/// See `webrev_pipeline::active::ws_replay` for the guardrails (scope,
/// destructive-content refusal, frame budget) and what this does not cover
/// (binary frames, XSS/SQLi payload interpretation).
#[derive(Args)]
pub struct WsReplayArgs {
    /// JSON report with captured `ws_frame` findings (alternative to --seed).
    #[arg(long)]
    pub report: Option<PathBuf>,
    /// Capture this URL's WebSocket traffic with a dynamic pass before replaying.
    #[arg(long = "seed", value_name = "URL")]
    pub seeds: Vec<String>,
    /// In-scope host suffix (repeatable). With `--seed` it bounds browser
    /// capture (defaults to seed hosts); with `--report` it is the explicit
    /// authorization the report scope is intersected with.
    #[arg(long = "scope", value_name = "HOST")]
    pub scope: Vec<String>,
    /// Trust the scope recorded inside the input report instead of passing
    /// `--scope`. Only for reports you produced yourself: a forged report
    /// otherwise defines its own scope and could direct account credentials
    /// at a third party.
    #[arg(long = "trust-report-scope")]
    pub trust_report_scope: bool,
    /// JSON AuthConfig applied to every replayed connection.
    #[arg(long)]
    pub auth: PathBuf,
    /// Optional second JSON AuthConfig. When given, every (possibly mutated)
    /// frame is also sent under this account; a byte-identical, non-empty
    /// response under both accounts is reported as a cross-account signal.
    #[arg(long)]
    pub b_auth: Option<PathBuf>,
    /// Replace the first occurrence of this literal substring in each
    /// frame's payload before resending (e.g. swap a captured object id for
    /// one owned by --b-auth). Requires --mutate-replace. Without either
    /// --mutate flag, frames are replayed verbatim.
    #[arg(long, requires = "mutate_replace")]
    pub mutate_find: Option<String>,
    /// Replacement text for --mutate-find.
    #[arg(long, requires = "mutate_find")]
    pub mutate_replace: Option<String>,
    /// Result report path, or '-' for stdout.
    #[arg(long, default_value = "webrev-ws-replay.json")]
    pub output: PathBuf,
    /// Shared live-connection budget across both accounts (also capped at
    /// `MAX_WS_REPLAY_FRAMES`).
    #[arg(long, default_value_t = 10, value_parser = parse_ws_max_requests)]
    pub max_requests: usize,
    /// Browser dwell time for the capture pass, in seconds (only with --seed).
    #[arg(long, default_value_t = 8, value_parser = parse_duration_secs)]
    pub duration_secs: u64,
    /// Mask credentials in the result report (raw by default, so the frame
    /// contents and evidence of a finding stay usable).
    #[arg(long, env = "WEBREV_REPORT_REDACT", action = clap::ArgAction::SetTrue, value_parser = clap::builder::BoolishValueParser::new())]
    pub redact: bool,
    /// Opt in to driven browser exploration during the `--seed` capture
    /// pass (observation-only by default when authenticated).
    #[arg(long)]
    pub explore: bool,
}

#[cfg(test)]
mod bounded_arg_tests;
