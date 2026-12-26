<p align="center">
  <img src="docs/assets/hero.svg" alt="webrev: Inspect. Probe. Investigate. — static, dynamic and active web security" width="100%">
</p>

<p align="center">
  <a href="https://github.com/MikeRoss27/RevWeb/actions/workflows/ci.yml"><img alt="CI workflow" src="https://img.shields.io/badge/ci-workflow-E5653F?style=flat-square&labelColor=211C1C"></a>
  <img alt="Rust 1.89+" src="https://img.shields.io/badge/rust-1.89%2B-E5653F?style=flat-square&labelColor=211C1C">
  <img alt="Platforms" src="https://img.shields.io/badge/platform-linux%20%C2%B7%20windows%20%C2%B7%20macos-FAF4E8?style=flat-square&labelColor=211C1C">
  <img alt="License MIT" src="https://img.shields.io/badge/license-MIT-FAF4E8?style=flat-square&labelColor=211C1C">
</p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#install">Install</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#pipeline-native">Pipelines</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#documentation">Docs</a>
</p>

<br>

**webrev** is a **web security analysis and testing toolkit** for application
assessment, reverse engineering and penetration testing. It combines static code
inspection, dynamic browser investigation and scoped active security probes.

Discover APIs, routes, parameters, GraphQL operations, source maps, credentials
and the technology stack. Investigate HTTP and WebSocket traffic, trace calls to
browser interactions, and probe access controls, CORS, redirects, exposed files
and injection signals. Findings carry severity, confidence, evidence and source
locations for triage in the CLI, TUI or structured reports.

Sessions stay in memory; export JSON, JSONL, CSV, URLs or readable text when
needed. The default `scan` runs static analysis; `--dynamic` adds browser-driven
investigation and `--active` adds security probes. The TUI exposes all three modes.

DOM XSS detection is measured on pinned external corpora, verified and
unverified flows never pooled: on sak3y (124 positives) verified recall is
102/124 (0.823, precision 0.981), rising to 113/124 (0.911) with the
separately reported unverified-caller tier; GHSA pre-fix 4/15, pwnfunction
9/14, npm background 0 flows. Method and remaining gaps:
[docs/benchmark-methodology.md](docs/benchmark-methodology.md).

> [!WARNING]
> **Authorized targets only.** The scope is fail-closed. Detected secrets are shown
> in plaintext in the TUI and reports. Staying within the bounds of your
> engagement is on you. Read [docs/security.md](docs/security.md) first.

## Features

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/assets/icons/crawl.svg" width="40" height="40" alt=""><br>
      <b>Bounded crawler</b><br>
      Breadth-first, scope-restricted, with <code>--max-pages</code>, <code>--max-depth</code>, <code>--max-concurrency</code> budgets and request jitter.
    </td>
    <td width="50%" valign="top">
      <img src="docs/assets/icons/extract.svg" width="40" height="40" alt=""><br>
      <b>Static extraction</b><br>
      HTML, JavaScript via regex <i>and</i> <code>swc</code> AST (<code>fetch</code>, <code>axios</code>, <code>XHR</code>, <code>WebSocket</code>), SPA routes, GraphQL, params. <code>/users/123</code> → <code>/users/{id}</code>.
    </td>
  </tr>
  <tr>
    <td valign="top">
      <img src="docs/assets/icons/sourcemap.svg" width="40" height="40" alt=""><br>
      <b>Source-map recovery</b><br>
      Fetches and parses <code>.map</code> files to re-mine the original, un-minified source for hidden endpoints and secrets.
    </td>
    <td valign="top">
      <img src="docs/assets/icons/secret.svg" width="40" height="40" alt=""><br>
      <b>Secret detection</b><br>
      Known credential shapes plus Shannon-entropy heuristics. Detected secrets are visible in plaintext by default, with fingerprints for deduplication.
    </td>
  </tr>
  <tr>
    <td valign="top">
      <img src="docs/assets/icons/stack.svg" width="40" height="40" alt=""><br>
      <b>Stack fingerprinting</b><br>
      Frameworks (Next.js, React, Vue, Angular…), BaaS / DB (Supabase, Firebase, Hasura, Cognito…) and servers (nginx, Express, Laravel, Rails…).
    </td>
    <td valign="top">
      <img src="docs/assets/icons/browser.svg" width="40" height="40" alt=""><br>
      <b>Dynamic analysis</b><br>
      Headless Chromium with injected <code>fetch</code>/XHR hooks, HAR capture, active SPA interaction (scroll + click) and WebSocket capture.
    </td>
  </tr>
  <tr>
    <td valign="top">
      <img src="docs/assets/icons/auth.svg" width="40" height="40" alt=""><br>
      <b>Authenticated scans</b><br>
      Cookies, headers and bearer tokens applied to both the HTTP client and the browser. Works through an intercepting proxy.
    </td>
    <td valign="top">
      <img src="docs/assets/icons/tui.svg" width="40" height="40" alt=""><br>
      <b>Live TUI</b><br>
      Endpoints / Findings / Vulns / Secrets / Tech / Logs / Status tabs streaming pipeline events, <code>/</code> filtering, severity sort, internal / external tagging.
    </td>
  </tr>
  <tr>
    <td valign="top">
      <img src="docs/assets/icons/pipe.svg" width="40" height="40" alt=""><br>
      <b>Pipeline-native</b><br>
      Seeds from stdin, reports as <code>json</code>, <code>jsonl</code>, <code>urls</code> or <code>csv</code>, a readable <code>text</code> triage view, plus an <code>openapi</code> spec reconstructed from the discovered surface. Data on stdout, chatter on stderr, closed pipes exit cleanly.
    </td>
    <td valign="top">
      <img src="docs/assets/icons/scope.svg" width="40" height="40" alt=""><br>
      <b>Fail-closed scope</b><br>
      Host-suffix include / exclude lists. An empty include list denies everything, so nothing leaves the engagement by accident.
    </td>
  </tr>
  <tr>
    <td valign="top" colspan="2">
      <img src="docs/assets/icons/secret.svg" width="40" height="40" alt=""><br>
      <b>Deeper static analysis</b><br>
      Exposed cloud buckets (S3 / GCS / Azure Blob), decoded JWTs (flags <code>alg:none</code> / <code>alg:HS*</code>) and bearer/storage tokens, client-side XSS by lightweight source→sink taint over DOM sinks, passive CSP / security-header policy review, and "ghost" endpoints hidden behind client-side role or feature-flag gates.
    </td>
  </tr>
  <tr>
    <td valign="top" colspan="2">
      <img src="docs/assets/icons/extract.svg" width="40" height="40" alt=""><br>
      <b>Active scanning</b> (<code>--active</code>, opt-in)<br>
      Light, capped vulnerability probing over discovered endpoints: missing security headers, cookie flags, credentialed CORS, content-verified sensitive files, open redirects, per-parameter SQL/XSS signals, differential template arithmetic, auth-free (IDOR-lite) access checks, content-verified path traversal/LFI, CRLF, SSRF and prototype-pollution signals, GraphQL introspection, and per-origin subdomain-takeover fingerprinting. Every attempt consumes the shared request budget; reports include proof tiers and actual coverage. Sends abnormal traffic — authorized targets only.
    </td>
  </tr>
  <tr>
    <td valign="top" colspan="2">
      <img src="docs/assets/icons/scope.svg" width="40" height="40" alt=""><br>
      <b>Header &amp; parameter mining</b> (<code>--header-mining</code> / <code>--param-mining</code>, opt-in, active pass only)<br>
      Hunts request headers the infrastructure trusts (identity, override, debug, cache families) and hidden parameters it honours (debug, identity, redirect, file families). Candidates come from static extraction of names the target code actually reads first, then an operator list, then an embedded curated core (1,181 headers, 3,000 params; the 5,000-path core ships as data for tranche 3, no probe sends it yet). Credential/destructive parameter names are never sent. Differential baseline + negative control, benign canaries only, unitary confirmation, hard budget, 429 stops the origin. Core data is MIT-sourced with attribution — see <a href="docs/wordlists.md">docs/wordlists.md</a> and <a href="THIRD_PARTY_LICENSES.md">THIRD_PARTY_LICENSES.md</a>.
    </td>
  </tr>
</table>

## Install

The full toolkit is `webrev` plus `webrev-tui`. It provides `scan`, `static`,
`dynamic`, `active`, `tui`, `report` and the targeted tools `compare`,
`bola`, `ws-replay` and `completions`. Prebuilt binaries need no Rust
toolchain.

### Linux and macOS

```sh
curl -fsSL https://github.com/MikeRoss27/RevWeb/releases/latest/download/install.sh | sh
```

The installer downloads the latest CLI/TUI release, verifies its SHA-256, and
installs `webrev` and `webrev-tui` in `~/.local/bin`. It prints the `PATH`
line to add if that directory is not already in your shell path.

Inspect the script before running it:

```sh
curl -fsSLO https://github.com/MikeRoss27/RevWeb/releases/latest/download/install.sh
less install.sh
sh install.sh
```

Pin a release or choose another directory:

```sh
curl -fsSL https://github.com/MikeRoss27/RevWeb/releases/download/v0.2.2/install.sh \
  | sh -s -- --version 0.2.2 --install-dir "$HOME/.local/bin"
```

### Windows

Open PowerShell and run:

```powershell
irm https://github.com/MikeRoss27/RevWeb/releases/latest/download/install.ps1 | iex
```

The installer downloads the latest CLI/TUI release, verifies its SHA-256,
installs `webrev.exe` and `webrev-tui.exe` in `%USERPROFILE%\.cargo\bin`, and
adds that directory to your user `PATH`. Open a new terminal afterwards.

Inspect the script before running it:

```powershell
irm https://github.com/MikeRoss27/RevWeb/releases/latest/download/install.ps1 -OutFile install.ps1
notepad install.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

Pin a release:

```powershell
$env:WEBREV_VERSION = '0.2.2'
irm https://github.com/MikeRoss27/RevWeb/releases/download/v0.2.2/install.ps1 | iex
```

> The Windows binaries are not code-signed, so SmartScreen may warn. Verify the
> SHA-256 shown by the installer, or use the manual steps below.

### Manual installation

Use these steps to verify the archive yourself, or when your platform is not
covered by the installers.

**Linux x86-64**

```sh
version=0.2.2
target=x86_64-unknown-linux-gnu
base=https://github.com/MikeRoss27/RevWeb/releases/download/v$version
curl -fsSLO "$base/webrev-$version-$target.tar.gz"
curl -fsSLO "$base/webrev-$version-$target.tar.gz.sha256"
sha256sum -c "webrev-$version-$target.tar.gz.sha256"
tar -xzf "webrev-$version-$target.tar.gz"
sh "webrev-$version-$target/scripts/install.sh"
```

**macOS** (Apple Silicon; use `x86_64-apple-darwin` on Intel)

```sh
version=0.2.2
target=aarch64-apple-darwin
base=https://github.com/MikeRoss27/RevWeb/releases/download/v$version
curl -fsSLO "$base/webrev-$version-$target.tar.gz"
curl -fsSLO "$base/webrev-$version-$target.tar.gz.sha256"
shasum -a 256 -c "webrev-$version-$target.tar.gz.sha256"
tar -xzf "webrev-$version-$target.tar.gz"
sh "webrev-$version-$target/scripts/install.sh"
```

**Windows x64** (PowerShell)

The `.sha256` file contains the expected hash and the archive name. The script
below verifies it before extracting:

```powershell
$version = '0.2.2'
$archive = "webrev-$version-x86_64-pc-windows-msvc.zip"
$base = "https://github.com/MikeRoss27/RevWeb/releases/download/v$version"
Invoke-WebRequest "$base/$archive" -OutFile $archive
Invoke-WebRequest "$base/$archive.sha256" -OutFile "$archive.sha256"
$expected = (Get-Content "$archive.sha256" -Raw).Trim().Split()[0]
$actual = (Get-FileHash $archive -Algorithm SHA256).Hash
if ($actual -ne $expected) { throw 'Checksum mismatch' }
Expand-Archive $archive -DestinationPath . -Force
.\webrev-$version-x86_64-pc-windows-msvc\scripts\install.ps1 -AddToPath
```

### After installation

```sh
webrev --version
webrev scan --seed https://your-authorized-target.example/
```

If `webrev` is not found, add the install directory to `PATH`:

```sh
# Linux/macOS
export PATH="$HOME/.local/bin:$PATH"
```

```powershell
# Windows
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
```

### Build from source

From a checkout, use the installer for your platform. Both installers require
Rust 1.89+, a C compiler and CMake.

```sh
# Linux and macOS
sh scripts/install.sh
```

```powershell
# Windows (Visual Studio C++ Build Tools)
./scripts/install.ps1
```

Already built? Add `-BinaryDir ./target/release` on Windows or
`--binary-dir ./target/release` on Unix. See
[installation and troubleshooting](docs/installation.md).

Chromium/Chrome is needed only for dynamic analysis. `CHROME` can point to its
executable. Static/active HTTP scans work without it.

### WebRev Passive (optional)

`webrev-passive` is a separate, offline edition for explicitly supplied local
files. It is **not** the scanner: it does not install `webrev`, has no crawler,
browser, probe engine or network client, and does not accept `scan` or `--seed`.

The latest published passive binary is
[passive-v0.2.0](https://github.com/MikeRoss27/RevWeb/releases/tag/passive-v0.2.0).
See [docs/passive.md](docs/passive.md).

## Quick start

```console
$ webrev scan --seed https://app.example.com/

  █████████████████
  █████████████████                   ██
  ████                ▄▄    ▄▄  ▄▄▄▄  ██▄▄▄  ▄▄ ▄▄▄  ▄▄▄▄  ▄▄    ▄▄
  ████     ▄▄▄▄▄▄▄▄   ██ ▄▄ ██ ██▄▄██ ██  ██ ██▀    ██▄▄██ ▀█▄  ▄█▀
  ████     ████████   ██▄██▄██ ██  ▄▄ ██  ██ ██     ██  ▄▄  ▀█▄▄█▀
  ████     ▀▀▀▀████    ▀▀  ▀▀   ▀▀▀▀  ▀▀▀▀▀  ▀▀      ▀▀▀▀     ▀▀
  ████         ████   web security toolkit · v0.2.2
  ████         ████   authorized targets only
```

`app.example.com` is a placeholder; replace it with your authorized target.

```bash
# Application assessment: static + browser investigation + active probes
webrev scan --seed https://app.example.com/ --dynamic --active

# Static inspection + report
webrev scan --seed https://app.example.com/

# Console triage: discard the session without writing a report
webrev scan --seed https://app.example.com/ --no-report

# Step by step, with budgets
webrev static --seed https://app.example.com/ --max-depth 2 --max-pages 200
webrev report --output report.json

# Authenticated, through an intercepting proxy
webrev scan --seed https://app.example.com/ --dynamic --active \
  --cookie "session=…" --header "X-Env: staging" --proxy http://127.0.0.1:8080

# Light active probing over discovered endpoints (opt-in, abnormal traffic)
webrev scan --seed https://app.example.com/ --active

# Header mining: trusted-header differential probing (opt-in, active pass)
webrev scan --seed https://app.example.com/ --active --header-mining

# Parameter mining: hidden-parameter differential probing (opt-in)
webrev scan --seed https://app.example.com/ --active --param-mining

# Interactive TUI (auto-starts static analysis · s / d / a / r / Tab / q)
webrev tui --seed https://app.example.com/
```

Scans show grouped vulnerabilities, full secrets, technologies and attack surface,
with severity, confidence, evidence and source URLs. The TUI has focused Secrets,
Vulns and Tech tabs; `a` launches active checks, `Enter` opens scrollable evidence.
IDOR/XSS/SQLi signals need manual verification. SSTI arithmetic uses two calculated
results and a payload-free control; OS RCE remains untested. Probe observations
and incomplete coverage are visible in reports and TUI details. See the
[research review](docs/active-research.md).

Exit status: `0` clean, `1` runtime error, `2` usage error, `3` `--fail-on` threshold hit,
`4` incomplete coverage (partial report written), `130` Ctrl-C interrupted
(partial report); precedence 130 > 4 > 3. Authenticated browser sessions are
observation-only by default (`--explore` opts in to driven interaction), the
Chromium sandbox is on by default, credentials bind to the exact seeded
origin, destructive-looking redirect/source-map targets are refused before
the GET, and `--max-pages` is a hard literal-GET budget (retries and
redirect hops included). Reports are `schema_version: 2`, written `0600`
without following symlinks. Details: [docs/security.md](docs/security.md).

```sh
webrev report --format text                    # inspect a saved JSON report
webrev scan --seed https://app.example.com/ --format jsonl --report - | jq .
```

## Pipeline-native

webrev fits into a security testing toolchain: seeds come in on stdin, results go
out on stdout, and the banner and logs stay on stderr.

```bash
# Subdomains in, static inspection results as JSON Lines on stdout
subfinder -d example.com | httpx -silent | webrev scan --scope example.com --format jsonl --report -

# In-scope endpoint URLs out, straight into a fuzzer or scanner
webrev report --format urls-exact --scope internal | ffuf -u FUZZ -w -
webrev report --format urls-exact --scope internal | nuclei

# High-severity findings as a spreadsheet
webrev report --format csv --min-severity high --output findings.csv
```

## How it works

<p align="center">
  <img src="docs/assets/pipeline.svg" alt="webrev: static analysis, dynamic browser investigation and active probes feed an in-memory session, reports and the live TUI" width="100%">
</p>

Each stage runs in its own tokio task, joined by bounded channels. Extraction is
pure and network-free; the browser path writes its findings straight to the same
store. A Cargo workspace keeps the layers honest:

| Crate | Role |
| --- | --- |
| `webrev-core` | Domain model, errors, sanitize / opsec / auth, URL normalization |
| `webrev-extract` | Pure, synchronous extractors + priority registry (zero I/O) |
| `webrev-storage` | `Storage` port + process-local in-memory sessions |
| `webrev-pipeline` | Crawl, static analysis, active security probes and in-memory storage |
| `webrev-browser` | Browser interaction, request hooks, HAR and WebSocket capture |
| `webrev-report` | JSON/JSONL/CSV/URL exports, grouped text triage + counters |
| `webrev-cli` | The `webrev` binary (clap subcommands) |
| `webrev-tui` | The `webrev-tui` binary + library (ratatui) |
| `webrev-passive` | Separate offline edition for explicitly supplied local files (no network client) |

The CLI builds lean with `--no-default-features`; the `tui` and `browser`
features are on by default and opt-out. MSRV is Rust 1.89 (edition 2021);
CI gates on a pinned toolchain (1.98.1).

## Documentation

| | Doc | What it covers |
| --- | --- | --- |
| <img src="docs/assets/icons/pipe.svg" width="24" alt=""> | [docs/installation.md](docs/installation.md) | One-command install, portable bundles, build prerequisites |
| <img src="docs/assets/icons/tui.svg" width="24" alt=""> | [docs/usage.md](docs/usage.md) | Commands, flags, env vars, TUI keys, worked examples |
| <img src="docs/assets/icons/pipe.svg" width="24" alt=""> | [docs/architecture.md](docs/architecture.md) | Workspace layout, crate responsibilities, pipeline data flow |
| <img src="docs/assets/icons/extract.svg" width="24" alt=""> | [docs/extractors.md](docs/extractors.md) | The extractor catalog, finding kinds, adding your own |
| <img src="docs/assets/icons/scope.svg" width="24" alt=""> | [docs/security.md](docs/security.md) | Authorization, scope, secret handling, responsible use |
| <img src="docs/assets/icons/pipe.svg" width="24" alt=""> | [docs/development.md](docs/development.md) | Source organization, size limits, local workflow |
| <img src="docs/assets/icons/pipe.svg" width="24" alt=""> | [docs/ci.md](docs/ci.md) | CI workflows, the `ci` gate, releases, known gaps |
| <img src="docs/assets/icons/scope.svg" width="24" alt=""> | [docs/wordlists.md](docs/wordlists.md) | Curated wordlist core, licences/manifest, header mining, tranche status |
| <img src="docs/assets/icons/extract.svg" width="24" alt=""> | [docs/benchmark-methodology.md](docs/benchmark-methodology.md) | Corpus method, verified/unverified tables, remaining detection gaps |
| <img src="docs/assets/icons/browser.svg" width="24" alt=""> | [docs/browser-observation.md](docs/browser-observation.md) | Observation-only policy, DOM Invader lite, explore opt-in |

## Brand

**Web security toolkit · Inspect. Probe. Investigate.** Static inspection, dynamic
browser investigation and active security testing share the same visual identity.
See [positioning and asset regeneration](docs/branding.md).

Logo, icons and diagrams live in [docs/assets/](docs/assets/): authored SVGs, text
outlined, no font dependency. The symbol is a blocky geometric "shifted tool",
set with [Inter](https://rsms.me/inter/) (OFL) for the wordmark and
[JetBrains Mono](https://www.jetbrains.com/lp/mono/) (OFL) for labels. Palette:
orange `#E5653F`, ink `#211C1C`, cream `#FAF4E8`. Orange is the one signal color,
used for the mark, the active tab and live state. The terminal banner and the
TUI empty state are drawn in half-block characters from
[`crates/webrev-core/src/brand.rs`](crates/webrev-core/src/brand.rs), which also
holds the palette.

## License

MIT. See the individual crate manifests. Embedded wordlist data is
MIT-sourced (SecLists, SamLists) with attribution in
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md); no AGPL or
non-standard-licence list is embedded.

<br>

<p align="center">
  <img src="docs/assets/logo.svg" width="48" alt="webrev">
  <br>
  <sub>authorized targets only</sub>
</p>
