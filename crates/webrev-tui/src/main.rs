// crates/webrev-tui/src/main.rs
//! Thin binary wrapper around `webrev_tui::run`.
// Justification: clap arg doc-comments double as `--help` text, where
// backticks and angle brackets would be noise (same as the CLI crate).
#![allow(clippy::doc_markdown)]

use clap::Parser;
use std::path::PathBuf;
use webrev_core::{EgressPolicy, Mission, MissionProfile, OpsecConfig, Scope};
use webrev_tui::{run, TuiOptions};

#[derive(Parser)]
#[command(
    name = "webrev-tui",
    version,
    about = "webrev · interactive web security analysis and testing"
)]
struct Args {
    /// Seed URL to analyze (repeatable).
    #[arg(long = "seed", value_name = "URL")]
    seeds: Vec<String>,
    /// In-scope host suffix (repeatable). Defaults to the seeds' hosts.
    #[arg(long = "scope", value_name = "HOST")]
    scope: Vec<String>,
    /// Mission name.
    #[arg(long, default_value = "webrev-mission")]
    name: String,
    /// Report output path for the 'r' key.
    #[arg(long, default_value = "webrev-report.json")]
    report: PathBuf,
    /// Mask credentials in the exported report (raw by default).
    #[arg(long, env = "WEBREV_REPORT_REDACT", action = clap::ArgAction::SetTrue, value_parser = clap::builder::BoolishValueParser::new())]
    redact: bool,
    /// Optional egress proxy (e.g. http://127.0.0.1:8080).
    #[arg(long, env = "WEBREV_PROXY")]
    proxy: Option<String>,
    /// Shared active request budget (the a action), including controls.
    #[arg(long, default_value_t = 200)]
    max_active_requests: usize,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    let include = if args.scope.is_empty() {
        args.seeds
            .iter()
            .filter_map(|s| Scope::host_of(s))
            .collect()
    } else {
        args.scope
    };
    let mission = Mission::new(args.name, Scope::new(include, vec![]), args.seeds);
    let opsec = OpsecConfig {
        active: webrev_core::ActiveLimits {
            max_requests: args.max_active_requests,
            ..webrev_core::ActiveLimits::default()
        },
        egress: EgressPolicy {
            proxy: args.proxy,
            allow_direct: true,
        },
        ..OpsecConfig::default()
    };

    run(TuiOptions {
        profile: MissionProfile::new(mission, opsec),
        report_path: args.report,
        redact_report: args.redact,
        // The standalone TUI has no --explore flag yet; authenticated
        // dynamic passes stay observation-only.
        explore: false,
        dom_invader: None,
        duration_secs: 8,
    })
    .await
}
