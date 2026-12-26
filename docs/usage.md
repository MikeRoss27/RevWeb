# Usage

`webrev` has ten subcommands: the scan pipeline (`scan`, `static`, `dynamic`,
`active`, `tui`), report conversion (`report`), and the targeted tools
(`compare`, `bola`, `ws-replay`, `completions`). `scan` is the one-shot
convenience wrapper; the others are the individual steps.

```text
webrev <COMMAND> [OPTIONS]
```

All scanning subcommands (`scan`, `static`, `dynamic`, `active`, `tui`) share
the same options below. `scan` adds a few of its own (see its section), and
`report` has its own, smaller set.

## Analysis and testing modes

- **Static**: fetch scoped resources, inspect HTML/JavaScript/source maps and
  recover APIs, parameters, routes, configuration, secrets and technologies.
- **Dynamic**: drive Chromium, interact with the application, attribute calls to
  clicks, and capture HTTP/HAR/WebSocket traffic. Application interactions can
  trigger authenticated requests and application state changes.
- **Active**: test the discovered surface with scoped security probes for access
  control, CORS, redirects, headers/cookies, exposed files and injection signals.

`scan` starts with static analysis. Select `--dynamic` / `--active` to combine the
modes, or use `s` / `d` / `a` in the TUI. The selected modes determine the traffic
sent to the target.

## Scan options (scan / static / dynamic / active / tui)

| Flag | Default | Description |
| --- | --- | --- |
| `--seed <URL>` | stdin | Seed URL to analyze. Repeatable. If omitted, seeds are read from stdin (one URL per line; `#` comments and blanks ignored). |
| `--stdin` | off | Also read seeds from stdin, merging them with any `--seed` values. |
| `--scope <HOST\|CIDR>` | seeds' hosts | In-scope host suffix, exact IP, or IP network. Repeatable. If omitted, derived from the seeds. |
| `--scope-file <PATH>` | — | JSON file with a non-empty `include` array and optional `exclude` array of host suffixes, IPs, or CIDRs. Lists combine with CLI values; exclusions win. |
| `--exclude <HOST\|CIDR>` | — | Out-of-scope host suffix, exact IP, or IP network. Repeatable. |
| `--name <NAME>` | `webrev-mission` | Mission name (env `WEBREV_NAME`). |
| `--proxy <URL>` | — | Egress proxy, e.g. `http://127.0.0.1:8080` (env `WEBREV_PROXY`). |
| `--header "<N: V>"` | — | Extra request header. Repeatable. |
| `--cookie "<n=v>"` | — | Cookie. Repeatable (collapsed into one `Cookie` header). |
| `--bearer <TOKEN>` | — | `Authorization: Bearer <token>` (env `WEBREV_BEARER`). |
| `--delay-min-ms <N>` | `150` | Lower bound of the inter-request delay window. |
| `--delay-max-ms <N>` | `600` | Upper bound of the inter-request delay window. |
| `--max-pages <N>` | `50` | Hard budget on literal GETs sent per crawl — retries, redirect hops and source-map fetches included, failures too (1–100000). |
| `--max-body-bytes <N>` | `20971520` (20 MiB) | Decoded crawl response body limit per page; a larger response is truncated rather than read in full. |
| `--max-active-requests <N>` | `200` | Total active HTTP requests, including controls and unsuccessful attempts. |
| `--header-mining` | off | Opt-in: differential header mining in the active pass — statically extracted header names first, then the embedded curated core, one benign-canary GET per candidate inside `--max-active-requests`, 429 stops the origin. See [`wordlists.md`](wordlists.md). Authorized targets only. |
| `--header-mining-max-candidates <N>` | `128` | Candidate cap per mined origin (1–5000); the shared active budget still applies. |
| `--wordlist-headers-file <PATH>` | — | Operator local header wordlist (one name per line), tested after static names, before the core. Implies `--header-mining`. |
| `--param-mining` | off | Opt-in: differential parameter mining in the active pass — statically extracted parameter names first, then the embedded curated core, one benign-canary GET per candidate appended to the query string inside `--max-active-requests`, 429 stops the origin. Credential/destructive names are never sent. See [`wordlists.md`](wordlists.md). Authorized targets only. |
| `--param-mining-max-candidates <N>` | `128` | Candidate cap per mined origin (1–5000); the shared active budget still applies. |
| `--wordlist-params-file <PATH>` | — | Operator local parameter wordlist (one name per line), tested after static names, before the core. Implies `--param-mining`. |
| `--allow-timing-probes` | off | Opt-in: lets the active timing-injection check execute a sleep-shaped command on the target when a parameter is vulnerable. The one documented exception to "active probes never execute OS commands" — see [`security.md`](security.md). Authorized targets only. |
| `--max-depth <N>` | `2` | Link-following depth from the seeds (0 = seeds only). |
| `--known-files` | off | Also fetch each seed origin's well-known files (`/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`, `/manifest.json`) inside the normal scope and `--max-pages` budget. JS chunks referenced from inside bundles (dynamic `import()`, manifest strings) are always followed, bounded by `--max-asset-depth`. |
| `--max-asset-depth <N>` | `3` | JS chunk chain depth: a page's script is level 1, a chunk it references level 2, and so on (0 = never follow chunks beyond page scripts). |
| `--dom-invader` | policy default | Opt in to DOM Invader lite (sink hooks + canary probes) in an observation-only/authenticated session. On by default when exploring unauthenticated; see [`browser-observation.md`](browser-observation.md). |
| `--no-dom-invader` | off | Disable DOM Invader lite canary probes entirely. |
| `--max-concurrency <N>` | `4` | Concurrent in-flight requests during the crawl. |
| `--duration-secs <N>` | `8` | Dynamic dwell time per seed (dynamic/tui only). |
| `--observation-only` | off | For `dynamic` and `scan --dynamic`: no driven scrolling/clicking; refuse methods other than GET/HEAD/OPTIONS. Page scripts still execute. This is the default when credentials are attached. Unsupported in TUI. |
| `--explore` | off | Opt in to driven browser exploration (scroll/click) in an authenticated session, for `dynamic`, `scan --dynamic`, and the `bola`/`ws-replay` capture pass. Conflicts with `--observation-only`. Unauthenticated passes explore by default. |
| `--report <PATH>` | `webrev-report.json` | Direct report output for CLI scans; export path for the TUI `r` key. |
| `--redact` | off (`WEBREV_REPORT_REDACT=1`) | Mask credentials in the exported report. **By default the report is raw**: URLs, response excerpts, captured frames and finding text keep what was captured, because that is the proof of a finding. A raw report holds live credentials, so keep it private and add `--redact` before sharing it; writing one to a file prints a one-line warning. Detected secret plaintext is kept in both modes, and object identifiers (numbers, UUIDs, short hex ids) are never masked, so even a masked report must be treated as confidential. Logs, errors and the end-of-scan summary are masked whatever the mode. See [`security.md`](security.md). |
| `--limit <N>` | `8` | Attack-surface rows listed in the CLI scan summary (the TUI has its own view). Vulnerabilities and secrets are always listed in full; the exported report keeps every row either way. Conflicts with `--all`. |
| `--all` | off | List every attack-surface row in the CLI scan summary (same as a `--limit` at or above the number of rows). |
| `--fail-on <SEVERITY>` | — | CLI scans only (the TUI ignores it): exit with status 3 when a vulnerability or secret at or above `low`, `medium`, `high`, or `critical` is found, for CI gates. Without it, findings never change the exit status. Exit status 4 (incomplete coverage, partial report written) and 130 (Ctrl-C interrupted) take precedence over 3; numeric arguments are range-validated and out-of-range values are usage errors (exit 2). |

Scope matching is **host-suffix** based: `--scope example.com` matches
`example.com` and `api.example.com`. The scope is **fail-closed** — an empty
include list denies everything.

IP literals and CIDRs are also supported, for example `--scope 192.0.2.0/24`
or `--exclude 192.0.2.128/25`. Direct HTTP clients filter resolved addresses
against CIDR rules before connecting. A hostname explicitly included by domain
may use its DNS addresses unless an excluded IP/CIDR matches. Chromium can
enforce IP/CIDRs on literal-IP URLs, but cannot verify a hostname's resolved IP.
Dynamic hostname requests fail closed when IP or CIDR exclusions are present;
CIDR-only scope supports dynamic requests to literal IP URLs, while hostname
URLs require an explicit hostname entry too.

Example `scope.json`:

```json
{
  "include": ["example.com", "vendor.test"],
  "exclude": ["admin.example.com"]
}
```

Run with `webrev scan --seed https://app.example.com/ --scope-file scope.json`.
An explicitly supplied file with no allowed hosts is rejected; it never falls
back to the seed-derived scope.

All scans hold their session in memory. No database is created. Detected secrets
are retained and shown in plaintext by default, including JSON, JSONL, CSV and
the TUI. No reveal flag is required. The fingerprint remains a deduplication key.

## Global options

These apply to every subcommand, before or after it.

| Flag | Default | Description |
| --- | --- | --- |
| `--no-banner` | off | Suppress the startup banner. |
| `--color <WHEN>` | `auto` | `auto` honours `NO_COLOR`, `CLICOLOR(_FORCE)` and TTY detection; `always` forces ANSI styling even when piped; `never` disables it. |
| `--quiet`, `-q` | off | Suppress progress and status lines on stderr; data on stdout is unaffected. |
| `--progress <MODE>` | `auto` | `auto` draws one in-place line on a terminal and plain lines elsewhere; `plain` emits append-only timestamped lines; `json` emits one JSON object per line; `none` disables progress. |

## `report` options

| Flag | Default | Description |
| --- | --- | --- |
| `--input <PATH>` | `webrev-report.json` | Existing full JSON report to convert or filter. |
| `--output <PATH>` | stdout | Write the report to a file instead of printing it. |
| `--format <FMT>` | `json` | `json` (full document), `jsonl` (one finding per line), `urls` (stored route templates such as `/users/{id}`, one per line, no query string), `urls-exact` (the concrete URLs as discovered, real ids and query strings, one per line), `requests` (`METHOD URL` per line, same concrete URLs), `csv` (findings table), `text` (grouped human-readable triage), `openapi` (reconstructed OpenAPI 3.1 spec), `dot` (Graphviz graph), or `graphml` (GraphML graph). |
| `--scope <SEL>` | `all` | Restrict endpoint output: `all`, `internal` (in-scope target), or `external` (third-party). |
| `--min-confidence <LVL>` | `low` | Drop findings below `low` / `medium` / `high`. |
| `--min-severity <LVL>` | `info` | Drop findings below `info` / `low` / `medium` / `high` / `critical`. `jsonl`/`csv` are ranked by severity; `csv` leads with a `severity` column. |
| `--redact` | off (`WEBREV_REPORT_REDACT=1`) | Mask credentials in the converted output (every format). The input is converted as it is: a report that was already masked when it was written cannot be restored. Object identifiers are never masked, only credentials. |

Informational messages go to stderr and the data to stdout, so every format
pipes cleanly (a closed pipe such as `| head` exits without error).

## Subcommands

### `scan`

One-shot: runs the static pipeline, then (with `--dynamic`) a dynamic pass over
the same session, then writes a report. The fastest way to go from a seed to
findings without chaining `static` + `report` by hand.

Adds to the shared scan options:

| Flag | Default | Description |
| --- | --- | --- |
| `--dynamic` | off | Also run a dynamic (headless Chromium) pass after the static scan, in the same session. |
| `--active` | off | Also run a light active-scan pass (see below) over every endpoint the static/dynamic passes discovered, plus the seeds themselves. Sends abnormal traffic — authorized targets only. |
| `--format <FMT>` | `json` | Format of the end-of-scan report: `json`, `jsonl`, `urls`, `urls-exact`, `requests`, `csv`, `text`, `openapi`, `dot`, or `graphml`. |
| `--no-report` | off | Print the scan summary, then discard the in-memory session without writing a report. |

```bash
webrev scan --seed https://app.example.com/                 # static + report
webrev scan --seed https://app.example.com/ --dynamic       # + headless pass
webrev scan --seed https://app.example.com/ --active        # + active probing
webrev scan --seed https://app.example.com/ --no-report     # console summary only
subfinder -d example.com | httpx | webrev scan              # seeds on stdin
```

The session disappears when the process exits. JSON reports can be converted
later with `webrev report --input <PATH> --format <FMT>`. If you choose another
format during the scan, that export is the only saved artifact.

### `static`

Fetches the seeds and crawls same-scope links (and their scripts + source maps),
runs every extractor, deduplicates, and holds findings in memory. Prints a summary
and writes a full JSON report directly to `--report`.

```bash
webrev static --seed https://app.example.com/ --max-depth 2 --max-pages 200

# Compose with a recon pipeline — seeds come from stdin, one URL per line
subfinder -d example.com | httpx -silent | webrev static --scope example.com
```

### `dynamic`

Drives a headless Chromium per in-scope seed: injects `fetch`/XHR hooks, applies
auth, scrolls and clicks to exercise SPA behaviour, captures the resulting
requests and WebSocket endpoints, and exports a JSON report directly to
`--report`. Requires a local Chrome/Chromium.

```bash
webrev dynamic --seed https://app.example.com/ --duration-secs 10 --cookie "session=…"
```

Chromium is auto-detected on `PATH`. For a non-standard install (Flatpak/Snap,
custom path), set `CHROME=/path/to/chromium`. On Arch Linux, `pacman -S chromium`
is detected out of the box.

### `active`

> [!WARNING]
> Unlike every other subcommand, `active` sends abnormal, intentionally
> malformed traffic to the target (injected characters, a spoofed `Origin`,
> probes for well-known sensitive paths). It is opt-in for a reason —
> authorized targets only. The probe client issues GET-shaped requests, skips
> known `POST`/`PUT`/`DELETE`/`PATCH` endpoints, and does not follow injected redirects.

Runs a light, capped battery of active checks against the mission seeds
(standalone) or, via `scan --active`, every endpoint already discovered by the
static/dynamic passes plus the seeds. Each check is a handful of requests, not
a wordlist brute-forcer:

The standalone command exports its findings as JSON directly to `--report`.

| Check | What it does |
| --- | --- |
| Security headers | Flags missing `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, and (on https) `Strict-Transport-Security`. |
| Cookie flags | Flags `Set-Cookie` entries missing `Secure` (https), `HttpOnly`, or `SameSite`. |
| CORS misconfiguration | Requires an arbitrary reflected Origin with `Access-Control-Allow-Credentials: true` on a successful response. Credentialless public reflection alone is not flagged. |
| Sensitive-file exposure | Compares a short path list against a nonexistent-path control and requires recognizable file content/magic, rather than a length difference alone. |
| Open redirect | For endpoints with a redirect-shaped parameter (`redirect`, `next`, `return`, `url`, …), swaps in a probe URL and checks whether the response blindly redirects there. |
| Parameter fuzzing | Mutates one query position at a time, preserving other raw pairs. Compares new SQL errors and literal HTML/XHTML reflection against a successful baseline; JSON is not classified as XSS. |
| IDOR-lite | Compares authenticated and anonymous id-shaped responses, omitting all mission headers and skipping recognized query credentials. Public resources can match; ownership is not established. |
| Template expressions | Two randomized arithmetic results plus a payload-free control verify expression evaluation in braces/dollar syntax. This does not prove OS command execution. |
| Path traversal / LFI | For file/path-shaped parameters, sends `../`-style and encoded payloads and content-verifies the response for `/etc/passwd` or `win.ini` signatures (not length alone). |
| CRLF / header injection | Injects an encoded `\r\n`-prefixed header into reflectable parameters and flags only when the response actually carries the injected header. |
| SSRF signal | For URL-valued parameters, substitutes a harmless unresolvable `.invalid` host — never internal/metadata addresses — and reports reflection or a behavior change as a low-confidence lead. Observational only. |
| Prototype pollution signal | Appends `__proto__[…]` / `constructor[prototype][…]` and flags a new 500 or reflected marker; a low-confidence lead for dynamic confirmation. |
| GraphQL introspection | For `graphql` endpoints, attempts an introspection query over GET and flags a `__schema`/`queryType` response. |
| Subdomain takeover | Fetches each origin root once and matches the body against known dangling-service signatures (GitHub Pages, S3 `NoSuchBucket`, Heroku, Fastly, Shopify, Surge, Read the Docs, Netlify). |

The active engine counts every HTTP attempt against a shared budget (default
200), including controls and unsuccessful requests. Each query/redirect/access
category also has 15 target attempts; at most four query positions are tested per
endpoint. Decoded bodies are limited to 512 KiB; oversized responses remain
inconclusive. Scope, jitter and cancellation apply to every request. A
`ScanCoverage` record exposes transport failures, HTTP refusals, scope
refusals, detector outcomes and reached limits. A refused scope target is not
reported as a negative test.
See [research review and proof boundaries](active-research.md).

```bash
webrev active --seed https://app.example.com/ --cookie "session=…"
webrev scan --seed https://app.example.com/ --active
```

### `tui`

Launches the interactive terminal UI and auto-starts a static scan. Keys:

| Key | Action |
| --- | --- |
| `Tab` / `→` | Next tab |
| `Shift-Tab` / `←` | Previous tab |
| `↑` / `k`, `↓` / `j` | Scroll the active list |
| `g` / `Home`, `G` / `End` | Jump to top / bottom (bottom re-enables follow) |
| `/` | Filter the active list (type to narrow, `Enter` apply, `Esc` clear) |
| `o` | Toggle severity ordering of the Endpoints/Findings list |
| `Enter` | Open or close record details. In Graph, focus the relations or open the selected neighbor. |
| `s` | Start a static scan |
| `d` | Start a dynamic scan |
| `a` | Run active checks over captured endpoints + seeds (authorized targets only) |
| `r` | Export the JSON report |
| `?` | Open/close the keyboard-help overlay |
| `q` / `Esc` | Close an open overlay, then quit |

Endpoints and Findings lead each row with a colored severity tag
(`CRIT`/`HIGH`/`MED`/`LOW`/`INFO`) and, for endpoints, an `int`/`ext` scope tag;
`o` reorders by severity. The focused Secrets, Vulns and Tech tabs share the same records and support
filtering, severity sorting and inspection. The Status tab shows scope counts,
IDOR/XSS/SQLi/SSTI counts and RCE as a timing-only signal (opt-in, never
confirmed). The latest active coverage appears
in Status. Details include structured probe observations, proof limits, severity,
confidence, full evidence and source; use arrows to scroll long details. Scans
run one at a time and the UI returns to ready when each task finishes.

The Graph tab shows relationships from the completed session. Press `/` to
filter nodes by label or kind, and use the list navigation keys to select a
node. The details pane shows incoming and outgoing links and the evidence
tier for an endpoint when available. Press `Enter` to focus the relations,
`↑` or `↓` to select one, and `Enter` again to open its neighbor. If the
neighbor is hidden by the filter, opening it clears the filter temporarily.
From the node list, `Esc` returns to the previous node and restores its
filter and selected relation. From the relations pane, `Esc` first returns
focus to the node list. Leaving the Graph tab also restores the suspended
filter. The tab refreshes after each scan, masks credentials in displayed
labels, and marks graphs whose node or edge count exceeded the configured
bound.

### `report`

Converts or filters an existing full JSON report (summary counters, endpoints,
and all findings). Mission metadata and detected secret values are preserved.

```bash
webrev report --format text         # grouped human-readable triage
webrev report                       # reads webrev-report.json and prints JSON
webrev report --output report.json  # writes it to a file

# Feed just the in-scope endpoint URLs into another tool
webrev report --format urls-exact --scope internal | ffuf -u FUZZ -w -

# Only the high-confidence findings, as a spreadsheet
webrev report --format csv --min-confidence high --output findings.csv

# Reconstruct an OpenAPI 3.1 spec of the discovered surface (marked UNVERIFIED)
webrev report --format openapi --output api.json

# Export observed component, endpoint, and parameter relations
webrev report --format dot --output relations.dot
webrev report --format graphml --output relations.graphml

# Reports are raw by default. `urls` lists route templates (`/users/{id}`, no
# query string); `urls-exact` lists the concrete URLs as discovered, so a
# fuzzer or replay tool gets the real object ids and parameters
webrev scan --seed https://app.example.com/
webrev report --format urls-exact | ffuf -u FUZZ -w -
webrev report --format requests     # METHOD URL per line (UNKNOWN when the verb is not known)

# Share a report: mask credentials (a raw one holds live ones)
webrev report --input webrev-report.json --redact --output shareable.json

# Compare stack and API routes across separate target reports
webrev compare --input target-a.json --input target-b.json --output comparison.json
```

### Automated cross-account BOLA checks

Use two test accounts and objects you own. Put each account's authentication in
a JSON file such as `{"cookies":[["sid","ACCOUNT_SESSION"]]}` or
`{"bearer":"TOKEN"}`. The `bola` command opens each seed in the browser under
both accounts, pairs GET object URLs with the same route shape and different
identifiers, then compares A→A, B→B, B→A, and A→B. It does not guess IDs or
send write requests.

```bash
webrev bola --seed https://app.example.com/ --scope example.com \
  --a-auth account-a.json --b-auth account-b.json
```

If the account-specific scans have already been captured, Chromium is not
needed for the comparison:

```bash
webrev bola --a-report account-a-report.json --b-report account-b-report.json \
  --a-auth account-a.json --b-auth account-b.json --output bola.json
```

The output is a JSON report with a coverage record and any cross-account
signals. A matching response still needs an ownership and privacy check before
it is treated as a vulnerability.

Each signal carries the proof, not only a verdict. The four observations
(`A own object`, `B own object`, `B reads A object`, `A reads B object`) each
record the method, URL, HTTP status, content type, a `sha256=` fingerprint of
the response and `body`: the first 4 KiB of the response (`body_truncated` is
true when it was longer; `body_bytes` is the full size). The evidence also has a
`diff` list that says which direction leaked (`B reads A's object: body
byte-identical to A's own response`) and which JSON fields tell the two owners'
objects apart (`email: "a@t.test" ≠ "b@t.test"`), up to 20 fields. Reports
written before this field existed still load for `--a-report`/`--b-report`.

The body is raw by default, because it is what you attach to a bug report.
`--redact` scrubs the body and the comparison for sharing, keeping the object
readable. A raw `bola` result contains the other account's data: treat it as
confidential.

### `ws-replay`

Replays, or mutates and replays, WebSocket frames captured by a dynamic pass.
It opens live connections to the captured socket URL, so use it only against
targets you are authorized to test. Frames are only replayed when their socket
URL is in the mission scope; the number of live connections is limited by
`--max-requests`, and the command refuses to run through a proxy.

Input is either an existing JSON report holding `ws_frame` findings
(`--report`) or one or more `--seed` URLs, which are first driven in Chromium
for `--duration-secs` to capture the frames. Give exactly one of the two.
`--auth` is required: a JSON file with the account's authentication, in the
same shape as for `bola` (`{"cookies":[["sid","ACCOUNT_SESSION"]]}` or
`{"bearer":"TOKEN"}`).

```bash
# Reproducibility check: resend the captured frames as account A
webrev ws-replay --report webrev-dynamic.json --auth account-a.json

# Swap an object id for one owned by account B, send the result under both
# accounts, and compare (IDOR-style)
webrev ws-replay --report webrev-dynamic.json --auth account-a.json \
  --b-auth account-b.json --mutate-find 101 --mutate-replace 202
```

| Flag | Meaning |
| --- | --- |
| `--report <PATH>` | JSON report with captured `ws_frame` findings (alternative to `--seed`). |
| `--seed <URL>` | Capture this URL's WebSocket traffic with a dynamic pass first (repeatable). |
| `--scope <HOST>` | In-scope host suffix for the capture (repeatable; defaults to the seed hosts). Only with `--seed`. |
| `--auth <PATH>` | Required. JSON authentication applied to every replayed connection. |
| `--b-auth <PATH>` | Second account. Every (possibly mutated) frame is also sent under it; a byte-identical, non-empty response under both accounts is reported as a cross-account signal. Must differ from `--auth`. |
| `--mutate-find <TEXT>` | Replace the first occurrence of this literal substring in each frame's payload before resending. Requires `--mutate-replace`. Without `--b-auth` the mutated frame is only replayed under `--auth`, with nothing to compare it against. |
| `--mutate-replace <TEXT>` | Replacement for `--mutate-find`. |
| `--output <PATH>` | Result report path, or `-` for stdout. Default `webrev-ws-replay.json`. |
| `--max-requests <N>` | Shared live-connection budget. Default 10; also capped internally. |
| `--duration-secs <N>` | Browser dwell time for the capture pass. Default 8. Only with `--seed`. |
| `--redact` | Mask credentials in the result report. Raw by default, so frame contents and evidence stay usable; also `WEBREV_REPORT_REDACT`. |

Without a `--mutate-*` flag the frames are replayed verbatim. The output is a
JSON report with the replayed frames, any cross-account signals and a coverage
record. A raw result can contain the other account's data: treat it as
confidential, and check ownership before treating a signal as a vulnerability.

## Environment variables

`WEBREV_NAME`, `WEBREV_PROXY`, and `WEBREV_BEARER` provide defaults
for the matching flags, so they can be set once per engagement.

## Standalone TUI binary

`webrev-tui` is also a thin binary with a reduced flag set
(`--seed`, `--scope`, `--name`, `--report`, `--proxy`). Prefer
`webrev tui …` for the full option set (auth, budgets).

## Reading results and piping a scan

All scan commands print a prioritized triage view to stdout and send progress to
stderr. Vulnerability and secret leads appear first, followed by technologies,
the first eight surface observations (`--limit N`, or `--all`), and a coverage
summary. The JSON report retains every finding and its full evidence;
`webrev report --format text` shows the complete human-readable version. Secrets
remain complete. Lead rows show severity (priority), status, confidence, and a
short evidence excerpt.
Technologies are signature matches; secret validity is not tested. XSS reflections, SQL errors, sensitive-file and
IDOR-lite observations require manual verification, independently of their
severity. Template arithmetic can confirm expression evaluation; OS RCE is never
confirmed, and the opt-in timing probe can only produce a correlated timing
signal. A count of zero is not proof of coverage. Use `--fail-on <SEVERITY>` to
turn findings at or above that level into exit status 3.

Use `--report -` on any CLI scan to send only the machine report to stdout (JSON
for standalone commands; `--format` selects it for `scan`). No file is created:

```sh
webrev scan --seed https://app.example.com/ --active --format jsonl --report - | jq .
webrev scan --seed https://app.example.com/ --format urls-exact --report - | httpx
webrev static --seed https://app.example.com/ --report - > findings.json
webrev scan --seed https://app.example.com/ --format text --report findings.txt
```

`--color never` or `NO_COLOR` disables CLI result styling; redirected output has
no ANSI escapes unless `--color always` is set. Machine exports retain the
original bytes; terminal views escape control characters so fetched content
cannot forge rows or terminal commands.
