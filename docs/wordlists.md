# Wordlists: curated core and header mining

webrev embeds a small curated wordlist core and uses it for opt-in
differential header mining. The design rule is extraction first:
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
local files (`--wordlist-headers-file`) are the supported way to use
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
sub-budget (half of `--max-active-requests` from that point) inside
the shared budget, which counts every probe including baselines,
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

## Not yet

Parameter/field mining and path discovery from the embedded
`params.txt`/`paths.txt` cores are the next tranches; the data,
loader, families and provenance are in place, but no probe sends
them yet. Cache-poisoning chaining (re-read without the header),
packet bisection and `wordlists fetch` for opt-in sources are
likewise future work, deliberately not half-shipped.
