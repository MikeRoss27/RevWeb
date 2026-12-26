# Wordlists: curated core, header and parameter mining

webrev embeds a small curated wordlist core and uses it for opt-in
differential header and parameter mining. The design rule is extraction first:
names the target itself reads are tested before any generic list.

## Embedded core

| File | Entries | Order |
|---|---:|---|
| `crates/webrev-pipeline/wordlists/headers.txt` | 1,181 | maison identity/debug/override/cache names, then SecLists request-header fields |
| `crates/webrev-pipeline/wordlists/params.txt` | 3,000 | maison impact names, then SamLists CommonCrawl frequency head |
| `crates/webrev-pipeline/wordlists/paths.txt` | 5,000 | maison, then SecLists `common.txt`, then raft-medium directories head |

Each entry carries a family (`identity`, `debug`, `override`,
`cache`, `admin`, `api`, …) and its provenance. The loader is
`webrev_pipeline::wordlists` (`headers()`, `params()`, `paths()`,
parsed lazily from `include_str!` data).

### Licences and provenance

Only MIT/Apache sources are embedded, with attribution in
`THIRD_PARTY_LICENSES.md` and a machine-readable manifest
(`crates/webrev-pipeline/wordlists/manifest.json`: source repo,
exact path, pinned commit and blob, licence, copyright, output
SHA-256 and counts). Regeneration is offline and deterministic:

```sh
python3 scripts/build_wordlist_core.py <dir-with-upstream-files>
```

Param Miner (non-standard licence), Arjun (AGPL-3.0) and Kiterunner
(AGPL-3.0, huge datasets) are **never embedded**. The SecLists files
derived from Param Miner (`BurpSuite-ParamMiner/*`,
`burp-parameter-names.txt`, synced from the param-miner repo) are
excluded for the same reason. Assetnote lists are not embedded
either: the repo is Apache-2.0 but the lists live on a CDN whose
licence labelling and monthly regeneration could not be verified
in December 2026, so they stay opt-in material. Operator-supplied
local files (`--wordlist-headers-file`, `--wordlist-params-file`)
are the supported way to use
any of those lists; their licence is the operator's responsibility.

## Header mining (opt-in)

```sh
webrev scan --seed https://app.example.com/ --active --header-mining \
  --max-active-requests 600
webrev active --seed https://app.example.com/ --header-mining \
  --header-mining-max-candidates 300 \
  --wordlist-headers-file ~/lists/my-headers.txt
```

Off by default, including on authenticated sessions. When enabled,
for up to 5 origins the check:

1. builds candidates in order — header names extracted statically
   from the target's code (`HeaderName` findings: `headers.get(…)`,
   `req.headers[…]`, `getHeader(…)`, `headers: { 'X-…': … }`),
   then the operator wordlist, then the embedded core — capped by
   `--header-mining-max-candidates` (default 128);
2. takes a repeated baseline (3 GETs) plus a negative-control
   unknown header; an unstable baseline or a control difference
   (WAF reacting to unknown headers, header-echo page) makes the
   origin inconclusive instead of producing noise. The baseline is
   refreshed periodically so content drift cannot confirm itself;
3. sends one GET per candidate with a benign canary value chosen
   per family (`1` for debug switches, `127.0.0.1` for IP headers,
   `revweb-canary.invalid` for host overrides, `GET` for method
   overrides, a unique canary token otherwise);
4. confirms any response difference with a unit repeat before
   reporting. Findings are `Signal` evidence with
   baseline/candidate/confirmation observations: the target reacts
   to the header, which is not by itself proof of identity trust,
   debug exposure or cache poisoning.

Safety rails, all inherited from the active probe client: strict
WHATWG scope, mission auth only to exact seeded origins, candidate
names that collide with auth headers are skipped, standard,
hop-by-hop, negotiation and credential-shaped headers
(`*cookie*`, `*auth*`, `*token*`, `*password*`, …) are never mined
with a fake credential — the maison identity names are the explicit
exception, probed with an identifier canary. Mining runs after the
classic checks, sequentially per origin, under a reserved
sub-budget (half of `--max-active-requests` from that point, shared
with parameter mining when both are enabled) inside the shared
budget, which counts every probe including baselines,
controls, confirmations and retries. Baseline and candidate
requests carry `Cache-Control: no-cache`; that asks shared caches
not to store mining responses but is not a guarantee against a
cache that ignores it, and host/URL override probes can still
reach a default vhost — run mining only where that is acceptable.
A `429` stops mining that origin immediately (recorded
inconclusive). Candidate/origin caps and truncated lists are
recorded inconclusive, never as a complete negative. Coverage for
`header_mining` is reported like every other active check,
including `not_selected` when the flag is off. The flags are a
usage error outside an active pass (`scan` without `--active`,
`static`, `dynamic`, `tui`).

## Parameter mining (opt-in, tranche 2)

```sh
webrev scan --seed https://app.example.com/ --active --param-mining \
  --max-active-requests 600
webrev active --seed https://app.example.com/ --param-mining \
  --param-mining-max-candidates 300 \
  --wordlist-params-file ~/lists/my-params.txt
```

Off by default, including on authenticated sessions. Same
differential engine as header mining, for up to 5 origins:

1. candidates in order — parameter names extracted statically
   from the target's code (`Parameter` findings, `Info`: names the
   code reads via `URLSearchParams`/`searchParams.get|has`,
   `location.search` parsing, `req.query`/`req.body` access and
   destructuring, `formData.get`, then query names, HTML form
   fields and JSON body keys it sends; validated, deduped
   case-sensitively, capped 256/file), then the operator
   wordlist, then the embedded 3,000-name core — capped by
   `--param-mining-max-candidates` (default 128). Static names are
   attributed to the origin whose code named them and never tested
   on another origin;
2. repeated baseline (3 GETs) plus a negative-control unknown
   parameter on the safest URL per origin (shallowest path, no
   query credentials, not a static asset); an unstable/5xx
   baseline or a control difference (parameter-echo page, WAF
   reacting to unknown names) makes the origin inconclusive.
   The baseline is refreshed every 32 candidates;
3. one GET per candidate, appended to the query string without
   overwriting or duplicating parameters already present (the
   existing query is preserved byte-for-byte, the fragment is
   dropped, an already-present name is known-present and skipped),
   with a benign canary value: `1` for debug/boolean switches, a
   small page number for pagination, the unique canary identifier
   otherwise — never a URL, path, amount, another user's id, or a
   payload;
4. unit confirmation before reporting. Findings are `Signal`
   evidence with baseline/candidate/confirmation observations,
   `Medium` severity for identity/redirect/file families, `Low`
   otherwise and for 4xx answers (type-validation differences are
   weak signals), `Medium` confidence only when the canary is
   reflected. The target reacting to a parameter is not by itself
   proof of a hidden debug, identity or mass-assignment flaw.

Credential-shaped, destructive and action-dispatch names are
never mined, from any source: segment matching (`password`,
`token`, `secret`, `session`, `csrf`, `auth`, `key`, `delete`,
`action`, `logout`, `pay`, `_method`, `cmd`, …) plus substring
motifs for fused spellings (`accesstoken`), so the embedded
core's own `token`/`key`/`secret`/`signature`/`action` entries
are filtered, not sent. There is no maison allowlist here,
unlike header identity names: a fake credential in a query
string lands in logs and caches. Tracking parameters (`utm_*`,
`fbclid`, …) and prototype-pollution shapes are also skipped.
The destructive-URL guard re-checks every resulting URL; a hit
is recorded inconclusive and nothing is sent.

**Unitary, not batched.** Grouping names per request (Param
Miner style) would cut a 128-candidate origin from ~135 GETs
(3 baseline + 1 control + 128 candidates + periodic re-baselines,
plus one confirmation per hit) to ~20, but one typed or
validating name in a packet — a 400 for `page=<canary>`, a
redirect winner, a format switch — masks every other name in it,
so a silent packet could never be reported as a clean negative,
and bisection would still need the unit confirmation. The
candidate cap is the budget lever instead; raise it (and
`--max-active-requests`) for deeper runs.

Query placement only: JSON/form field names the extractor finds
are tested as query parameters (many frameworks merge both), but
this check never sends a body. OpenAPI documents are reconstructed
as output, not parsed as input, so no `parameters` are extracted
from a target spec. Renamed `URLSearchParams` receivers
(`const sp = new URLSearchParams(…); sp.get(…)`) and JSX form
fields in `.js` files are known extraction misses. Mining runs
after the classic checks under the shared reserved sub-budget
described above; a `429` stops the origin (inconclusive), a
candidate `503` is inconclusive, caps/truncation are inconclusive
never a complete negative, and `param_mining` coverage is always
reported, including `not_selected` when the flag is off. The
flags are a usage error outside an active pass (`scan` without
`--active`, `static`, `dynamic`, `tui`).

## Not yet

Path discovery from the embedded `paths.txt` core is tranche 3;
the data, loader, families and provenance are in place, but no
probe sends paths yet. Body-field (JSON/form) placement for
parameter mining, cache-poisoning chaining (re-read without the
header/parameter),
packet bisection and `wordlists fetch` for opt-in sources are
likewise future work, deliberately not half-shipped.
