//! Wire-level regression fixtures: positives, controls and incomplete scans.
mod bola;
mod fixture;
mod header_mining;
mod limits;
mod mcp;
mod param_mining;
mod proofs;
mod recon;
mod safety;
mod timing;

use super::*;
use fixture::{Fixture, Reply};
use webrev_core::{ActiveLimits, AuthConfig};

fn config() -> OpsecConfig {
    OpsecConfig {
        delay_min_ms: 0,
        delay_max_ms: 0,
        ..OpsecConfig::default()
    }
}

fn coverage(findings: &[Finding]) -> &webrev_core::ActiveCoverage {
    findings
        .iter()
        .find_map(|f| f.coverage.as_ref())
        .expect("coverage recorded")
}

async fn scan(fixture: &Fixture, paths: &[&str], opsec: &OpsecConfig) -> Vec<Finding> {
    // Mirror the CLI: the fixture origin is the seeded origin, hence the
    // only origin mission auth may ride to.
    let mut owned;
    let opsec = if opsec.auth_origins.is_empty() {
        owned = opsec.clone();
        owned.auth_origins =
            webrev_core::auth_origins_from_seeds(std::slice::from_ref(&fixture.origin));
        &owned
    } else {
        opsec
    };
    let endpoints: Vec<_> = paths
        .iter()
        .map(|path| {
            Endpoint::new(
                format!("{}{path}", fixture.origin),
                Method::Get,
                Source::Html,
            )
        })
        .collect();
    run_active_scan(
        opsec,
        &Scope::new(vec!["127.0.0.1".into()], vec![]),
        SessionId::new(),
        &endpoints,
        CancellationToken::new(),
    )
    .await
    .unwrap()
}
