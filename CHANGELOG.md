# Changelog

All notable changes to webrev are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Reliability and
benchmark history lives in [docs/changelog-reliability.md](docs/changelog-reliability.md).

## [Unreleased]

- DOM XSS detector (PR3): form-value sources, DOM element bindings,
  JSX-gated component props, param summaries and a separately measured
  unverified-caller tier. sak3y verified recall 65/124 → 102/124
  (precision 0.981), 113/124 with the unverified tier never pooled;
  GHSA pre-fix 1/15 → 4/15. See `docs/benchmark-methodology.md`.
- Fail-closed hardening: exit 4 on incomplete coverage and 130 on
  Ctrl-C (partial report), credentials bound to the exact seeded
  origin, observation-only browser sessions by default when
  authenticated (`--explore` opt-in), DOM Invader lite, Chromium
  sandbox by default, report `schema_version: 2` written `0600`,
  destructive guard on redirect/source-map targets, and `--max-pages`
  as a hard literal-GET budget (retries and hops included).
- Wordlists tranche 1: embedded curated core (headers 1,181 /
  params 3,000 / paths 5,000, MIT-sourced with manifest and
  attribution in `THIRD_PARTY_LICENSES.md`), static header-name
  extraction, and opt-in `--header-mining` differential probing.
- Wordlists tranche 2: static parameter-name extraction (names the
  code reads — `URLSearchParams`/`searchParams.get|has`,
  `location.search`, `req.query`/`req.body`, form fields, JSON
  keys) and opt-in `--param-mining` differential probing on the
  shared mining engine (unitary candidates, negative control,
  unit confirmation, credential/destructive names never sent).
  Paths data ships ready for tranche 3; no probe sends it yet.
- Dependencies: swc_core 86, wasmparser 0.264, grouped minor/patch
  and GitHub Actions updates. CLI `tui`/`browser` features are
  opt-out (`--no-default-features` builds lean).

## [0.2.2] - 2026-12-09

- Added standalone `install.sh` and `install.ps1` release assets with a
  one-line install for Linux, macOS and Windows, plus manual verification
  steps. Release drafts now include both installers and their checksums.
- Reworked the README and installation guide around the prebuilt installers.
- Separated CLI progress from log output so log records stay on their own
  lines.
- Labelled interrupted console summaries as `SCAN INTERRUPTED` and included
  the report path in write errors.
- Honored `CARGO_TARGET_DIR` / `CARGO_BUILD_TARGET_DIR` in both source
  installers and added a regression test.

## [0.2.1] - 2026-12-08

- Clarified installation: the CLI and TUI edition is listed first, and the
  Passive edition is documented as a separate local-file inspector that does
  not install `webrev` or provide `scan`.
- Fixed the installation guide's release links and version examples.

## [0.2.0]

- Added a TUI Graph tab for completed scans with node filtering, navigation
  along directed relations, endpoint evidence tiers, and redacted labels.
- Added a Nuxt application manifest adapter for build IDs and prerendered
  paths.
- Added CDP page provenance to browser findings and displayed it in TUI
  details and the relation graph. Repeated browser requests retain distinct
  click attributions within the provenance limit.
- Reused graph nodes for identical absolute resource and provenance URLs
  and restored suspended filters when leaving the Graph tab.
- Pinned the Linux archive checksum in the README. Both the Unix and
  Windows installers now require the bundle manifest and verify that both
  staged binaries run before replacing installed files.
- Tightened short secret detection to match complete credential property
  names.
- Reported relative JavaScript URL concatenations as templates when runtime
  components are unknown, including templates read through a supported local
  alias in `fetch`.

- Updated `serde_json` to address RUSTSEC-2026-0649 and RUSTSEC-2026-0650.

## [0.1.0] - 2026-11-27

First public release. Static, dynamic and active analysis of web applications,
with a CLI (`webrev`) and a terminal UI (`webrev-tui`).

### Analysis

- Static extraction of endpoints, secrets, technologies, embedded config,
  dynamic imports, webpack/Vite chunk manifests, service workers and
  GraphQL introspection signals.
- Dynamic capture through headless Chromium: live HTTP and WebSocket traffic.
- Active, opt-in probes: security headers, cookies, CORS, sensitive files,
  open redirects, reflected XSS and SQL error signals, IDOR-lite, a
  timing-based command-injection probe and an MCP tool-exposure check.
- GraphQL introspection recovers the live schema, not just the signal.
- `bola`: cross-account object-access comparison, keeping the response body
  and the A/B comparison as evidence.
- `ws-replay`: controlled replay and bounded mutation of captured WebSocket
  frames, with an optional cross-account comparison.
- DOM XSS taint follows namespace imports, re-exports and local functions;
  cross-file `postMessage` handlers are linked.

### Correlation and reporting

- Endpoint evidence tiers (`observed` > `static` > `inferred`), kept through
  merges and shown in reports and the TUI.
- `compare`: cross-target fingerprint correlation with explicit `weak`,
  `moderate` and `strong` tiers.
- Report formats: JSON, text, DOT, GraphML, `urls-exact` and `requests`.
- Reports are exported raw by default; `--redact` masks credentials in every
  format.

### CLI and TUI

- Grouped `--help` with per-command examples, and shell completions.
- Unified color policy: `--color`, `NO_COLOR`, `CLICOLOR` and a 256-color
  fallback.
- Live scan progress on stderr (`--progress`, `--quiet`), a width-aware triage
  summary with `--limit` / `--all`.
- Errors carry hints. Exit codes: 1 runtime, 2 usage, 3 `--fail-on` threshold.
- TUI: quit confirmation, progress line, toasts, empty states, overwrite-safe
  async export, redraw only on change.

### Fixed

- Relative URLs in finding text are masked like the `url` field under
  `--redact`, including short values.
- A malformed `--header` or `--cookie` is now a usage error (exit 2) instead
  of being dropped silently, which used to run the scan without credentials.
- The `ws-replay` command now shows the startup banner.
- Capped response-body size in the crawl fetch stage, the dynamic-capture HAR
  collector and `Finding::provenances` growth.
- A probe-evidence excerpt is no longer cut in the middle of a secret.
- `cargo doc -D warnings` is clean again (public docs no longer link to a
  private item).
- The active cancellation test no longer depends on wall-clock timing under
  load.

### Security

- Dependencies updated past RUSTSEC-2026-0592 (`url`), RUSTSEC-2026-0385
  (`ctutils`) and RUSTSEC-2026-0486 (`rustix`); `rustls-webpki` and
  `webpki-root-certs` moved off the emSign distrust advisories.

### Known limitations

- Only the Windows and Linux release bundles have been validated locally; the
  macOS bundles are built by `bundles.yml`, which has not run yet.
- No correlation on TLS certificates or error pages; no route-to-endpoint or
  endpoint-to-technology links in the relation graph (see
  [docs/roadmap.md](docs/roadmap.md)).
