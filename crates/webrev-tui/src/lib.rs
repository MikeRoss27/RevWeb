// crates/webrev-tui/src/lib.rs
// Justification: this is an application crate (anyhow at the boundary); the
// event loop and scan launchers are inherently long and side-effecting, so a
// handful of noisy pedantic lints are allowed with intent.
#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::module_name_repetitions,
    clippy::too_many_lines
)]

//! `webrev-tui`: a `ratatui` front-end that runs the pipeline live and renders
//! endpoints, findings, logs, and status across four tabs.
//!
//! Exposed as a library so the `webrev` CLI's `tui` subcommand can launch it,
//! and as a thin binary of its own.

pub(crate) mod app;
pub(crate) mod events;
pub(crate) mod ui;

/// Brand assets and color policy live in `webrev-core` (ARCH-14) so
/// the CLI need not depend on this crate for branding; re-exported
/// for the TUI's internal `crate::brand` / `crate::color` paths.
pub use webrev_core::{brand, color};

mod runtime;

pub use runtime::{run, TuiOptions};
