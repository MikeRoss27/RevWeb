// crates/webrev-cli/src/cli.rs
//! Command-line surface (clap derive + `WEBREV_` environment variables).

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

/// Arguments for the one-shot `scan` command: the shared scan options plus a
/// couple of convenience switches that chain the steps together.
#[derive(Args)]
pub struct ScanAllArgs {
    #[command(flatten)]
    pub scan: ScanArgs,
    /// Also run a dynamic (headless Chromium) pass after the static scan,
    /// reusing the same session.
    #[arg(long)]
    pub dynamic: bool,
    /// Also run a light active-scan pass (security headers, CORS, cookie
    /// flags, sensitive-file exposure, open redirect, parameter fuzzing,
    /// IDOR-lite) over the endpoints the static/dynamic passes discovered.
    /// Sends abnormal traffic to the target — authorized targets only.
    #[arg(long)]
    pub active: bool,
    /// Report format written at the end of the scan.
    #[arg(long, value_enum, default_value_t = Format::Json)]
    pub format: Format,
    /// Skip writing the end-of-scan report; discard the in-memory session
    /// after printing the scan summary.
    #[arg(long)]
    pub no_report: bool,
}

/// Arguments shared by the scanning subcommands.
// Justification: each bool is an independent CLI switch, not a state machine.
#[allow(clippy::struct_excessive_bools)]
#[derive(Args)]
pub struct ScanArgs {
    /// Seed URL to analyze (repeatable). When omitted, seeds are read from
    /// stdin (one URL per line), so `webrev` composes with other tools:
    /// `subfinder -d x.com | httpx | webrev static`.
    #[arg(help_heading = "Target & scope", long = "seed", value_name = "URL")]
    pub seeds: Vec<String>,
    /// Read seed URLs from stdin even if `--seed` was also given (merge both).
    #[arg(help_heading = "Target & scope", long)]
    pub stdin: bool,
    /// In-scope host suffix (repeatable). Defaults to the seeds' hosts.
    #[arg(help_heading = "Target & scope", long = "scope", value_name = "HOST")]
    pub scope: Vec<String>,
    /// JSON file containing explicit `include` and optional `exclude` host lists.
    #[arg(
        help_heading = "Target & scope",
        long = "scope-file",
        value_name = "PATH"
    )]
    pub scope_file: Option<std::path::PathBuf>,
    /// Out-of-scope host suffix (repeatable).
    #[arg(help_heading = "Target & scope", long = "exclude", value_name = "HOST")]
    pub exclude: Vec<String>,
    /// Mission name.
    #[arg(
        help_heading = "Target & scope",
        long,
        env = "WEBREV_NAME",
        default_value = "webrev-mission"
    )]
    pub name: String,
    /// Optional egress proxy (e.g. http://127.0.0.1:8080).
    #[arg(help_heading = "Network & auth", long, env = "WEBREV_PROXY")]
    pub proxy: Option<String>,
    /// Extra request header "Name: Value" (repeatable).
    #[arg(
        help_heading = "Network & auth",
        long = "header",
        value_name = "NAME: VALUE"
    )]
    pub headers: Vec<String>,
    /// Cookie "name=value" (repeatable).
    #[arg(
        help_heading = "Network & auth",
        long = "cookie",
        value_name = "NAME=VALUE"
    )]
    pub cookies: Vec<String>,
    /// Bearer token sent as `Authorization: Bearer <token>`. Prefer
    /// `WEBREV_BEARER` or `--auth-file`: argv is visible in `ps`/CI logs.
    #[arg(help_heading = "Network & auth", long, env = "WEBREV_BEARER")]
    pub bearer: Option<String>,
    /// JSON auth file (`{"headers":[["Name","value"]],"cookies":[["name","value"]],"bearer":"…"}`,
    /// same shape as the BOLA account files). The safer source for
    /// credentials: `--header`/`--cookie`/`--bearer` values are visible in
    /// the process list. Auth is sent only to the exact seed origins.
    #[arg(
        help_heading = "Network & auth",
        long = "auth-file",
        value_name = "PATH"
    )]
    pub auth_file: Option<PathBuf>,
    /// Lower bound of the inter-request delay window, in milliseconds.
    #[arg(help_heading = "Budgets & pacing", long, default_value_t = 150, value_parser = parse_delay_ms)]
    pub delay_min_ms: u64,
    /// Upper bound of the inter-request delay window, in milliseconds.
    #[arg(help_heading = "Budgets & pacing", long, default_value_t = 600, value_parser = parse_delay_ms)]
    pub delay_max_ms: u64,
    /// Maximum resources fetched per crawl (hard budget).
    #[arg(help_heading = "Budgets & pacing", long, default_value_t = 50, value_parser = parse_max_pages)]
    pub max_pages: usize,
    /// Decoded crawl response body limit per page, in bytes. A larger
    /// response is truncated to this many bytes rather than read in full.
    #[arg(
        help_heading = "Budgets & pacing",
        long,
        default_value_t = 20 * 1024 * 1024,
        value_parser = parse_max_body_bytes
    )]
    pub max_body_bytes: usize,
    /// Shared active request budget, including controls and failed requests.
    #[arg(help_heading = "Budgets & pacing", long, default_value_t = 200, value_parser = parse_max_active_requests)]
    pub max_active_requests: usize,
    /// Opt-in: let the active timing-injection check actually execute a
    /// sleep-shaped command on the target when a parameter is vulnerable.
    /// Off by default — every other active probe is GET-shaped and never
    /// executes OS commands, writes files, or triggers callbacks (see
    /// `docs/security.md`, "Probe behavior"). Authorized targets only.
    #[arg(help_heading = "Budgets & pacing", long)]
    pub allow_timing_probes: bool,
    /// Maximum link-following depth from the seeds (0 = seeds only).
    #[arg(help_heading = "Budgets & pacing", long, default_value_t = 2, value_parser = parse_max_depth)]
    pub max_depth: usize,
    /// Opt in to fetching each seed origin's well-known files
    /// (/robots.txt, /sitemap.xml, /.well-known/security.txt,
    /// /manifest.json) inside the normal scope and page budget.
    /// Off by default: four extra requests per origin.
    #[arg(help_heading = "Budgets & pacing", long)]
    pub known_files: bool,
    /// Maximum JS chunk chain depth: a page's script is level 1, a
    /// chunk it references level 2, and so on (0 = never follow
    /// chunks beyond page scripts). The page budget still applies.
    #[arg(help_heading = "Budgets & pacing", long, default_value_t = 3, value_parser = parse_max_depth)]
    pub max_asset_depth: usize,
    /// Maximum concurrent in-flight requests during the crawl.
    #[arg(help_heading = "Budgets & pacing", long, default_value_t = 4, value_parser = parse_max_concurrency)]
    pub max_concurrency: usize,
    /// Crawl frontier order. `bfs` (default) is strict first-in-first-out,
    /// unchanged from prior releases. `best-first` is deterministic, not
    /// adaptive: it prioritizes shallower pages and scripts/source maps
    /// over plain navigation links, with discovery order breaking ties.
    #[arg(
        help_heading = "Budgets & pacing",
        long,
        value_enum,
        default_value_t = CrawlerStrategyArg::Bfs
    )]
    pub crawler_strategy: CrawlerStrategyArg,
    /// Dynamic dwell time per seed, in seconds.
    #[arg(help_heading = "Budgets & pacing", long, default_value_t = 8, value_parser = parse_duration_secs)]
    pub duration_secs: u64,
    /// Browser observation only: no driven clicks/scroll; refuse non-GET/HEAD/OPTIONS.
    /// Page scripts, GET and WebSockets can still mutate state. For dynamic and scan --dynamic.
    /// This is the default when credentials are attached; see --explore.
    #[arg(help_heading = "Budgets & pacing", long, conflicts_with = "explore")]
    pub observation_only: bool,
    /// Opt in to driven browser exploration (scroll/click) in an
    /// authenticated session. Without it, a dynamic pass with credentials
    /// attached is observation-only, because clicks can fire
    /// state-changing requests. Unauthenticated passes explore by default.
    #[arg(help_heading = "Budgets & pacing", long)]
    pub explore: bool,
    /// Opt in to DOM Invader lite (sink hooks + canary probes via
    /// fragment/query/postMessage/storage/form-fill, never a form
    /// submit) in an observation-only/authenticated session. It is
    /// already on by default when exploring unauthenticated.
    #[arg(
        help_heading = "Budgets & pacing",
        long,
        conflicts_with = "no_dom_invader"
    )]
    pub dom_invader: bool,
    /// Disable DOM Invader lite canary probes entirely.
    #[arg(help_heading = "Budgets & pacing", long)]
    pub no_dom_invader: bool,
    /// Report output path (or the TUI's 'r' key). Use '-' for stdout in CLI scans.
    #[arg(help_heading = "Output", long, default_value = "webrev-report.json")]
    pub report: PathBuf,
    /// Mask credentials in the exported report (URLs, evidence, captured
    /// frames, finding text) so it can be shared. By default the report is raw
    /// and keeps every captured value: treat it as confidential.
    #[arg(help_heading = "Output", long, env = "WEBREV_REPORT_REDACT", action = clap::ArgAction::SetTrue, value_parser = clap::builder::BoolishValueParser::new())]
    pub redact: bool,
    /// Attack-surface rows listed in the scan summary (the report keeps all of them).
    #[arg(long, help_heading = "Output", default_value_t = crate::commands::SUMMARY_LIMIT, value_name = "N", conflicts_with = "all", value_parser = parse_limit)]
    pub limit: usize,
    /// List every attack-surface row in the scan summary.
    #[arg(long, help_heading = "Output")]
    pub all: bool,
    /// Exit with status 3 when a vulnerability or secret at or above this
    /// severity was found (for CI gates). Without it findings never change the
    /// exit status.
    #[arg(long, help_heading = "Output", value_enum, value_name = "SEVERITY")]
    pub fail_on: Option<SeveritySel>,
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
mod bounded_arg_tests {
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
}
