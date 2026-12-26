//! Arguments shared by the scanning subcommands (`scan`, `static`,
//! `dynamic`, `active`, `tui`), re-exported from the parent module.

use super::{
    parse_delay_ms, parse_duration_secs, parse_limit, parse_max_active_requests,
    parse_max_body_bytes, parse_max_concurrency, parse_max_depth, parse_max_pages,
    parse_mining_candidates, CrawlerStrategyArg, Format, SeveritySel,
};
use clap::Args;
use std::path::PathBuf;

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
    /// Hard crawl budget in literal GETs sent (retries, redirect hops
    /// and source-map fetches included).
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
    /// Opt-in: differential header mining during the active pass.
    /// Tests header names extracted statically from the target, then
    /// the embedded curated core, one benign-canary GET per candidate
    /// inside --max-active-requests. Off by default; authorized
    /// targets only. See docs/wordlists.md.
    #[arg(help_heading = "Budgets & pacing", long)]
    pub header_mining: bool,
    /// Candidate cap per mined origin (static names first). The
    /// shared --max-active-requests budget still applies on top.
    #[arg(help_heading = "Budgets & pacing", long, default_value_t = 128, value_parser = parse_mining_candidates)]
    pub header_mining_max_candidates: usize,
    /// Operator-supplied local header wordlist (one name per line),
    /// tested after statically extracted names and before the
    /// embedded core. Implies --header-mining. Lists whose licence
    /// forbids redistribution (Param Miner, Arjun) belong here,
    /// never in the binary.
    #[arg(
        help_heading = "Budgets & pacing",
        long = "wordlist-headers-file",
        value_name = "PATH"
    )]
    pub wordlist_headers_file: Option<PathBuf>,
    /// Opt-in: differential parameter mining during the active
    /// pass. Tests parameter names extracted statically from the
    /// target, then the embedded curated core, one benign-canary
    /// GET per candidate inside --max-active-requests. Off by
    /// default; authorized targets only. See docs/wordlists.md.
    #[arg(help_heading = "Budgets & pacing", long)]
    pub param_mining: bool,
    /// Candidate cap per mined origin (static names first). The
    /// shared --max-active-requests budget still applies on top.
    #[arg(help_heading = "Budgets & pacing", long, default_value_t = 128, value_parser = parse_mining_candidates)]
    pub param_mining_max_candidates: usize,
    /// Operator-supplied local parameter wordlist (one name per
    /// line), tested after statically extracted names and before
    /// the embedded core. Implies --param-mining. Lists whose
    /// licence forbids redistribution (Param Miner, Arjun) belong
    /// here, never in the binary.
    #[arg(
        help_heading = "Budgets & pacing",
        long = "wordlist-params-file",
        value_name = "PATH"
    )]
    pub wordlist_params_file: Option<PathBuf>,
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
