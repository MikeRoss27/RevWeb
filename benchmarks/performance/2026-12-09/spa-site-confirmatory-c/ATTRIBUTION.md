# Batch C attribution: where the +22.8% p95 delta comes from

Triage date: 2026-12-09. Compared revisions: baseline `61b843d`, current
`36227fd` (v0.2.2). Batch C verdict of record: pooled p95 **+22.8%**
(95% CI +18.5% .. +28.3%), RSS max +9.5%, frozen rule **FAIL**.

The two fixed batch C binaries were reused for every measurement below, so the
numbers refer to the exact measured bytes:

| Binary | SHA-256 (first 12) |
|---|---|
| `webrev-baseline-61b843d` | `e1c80a7cd16b` |
| `webrev-current-36227fd` | `d68df154e787` |

## 1. What the archive contains (mined first, no builds)

| Archive | Stage-level data | Usable for batch C? |
|---|---|---|
| `2026-12-09/spa-site-confirmatory-c/invocation0{1..6}/results.json` | **None.** Per-run `wall_seconds` and `max_rss_kib` only, plus summaries | It is the batch itself; no stage split |
| `2026-10-19/spa-site-pooled/stage-timing/extractors.txt` | Per-extractor medians, baseline `61b843d` vs current `6b33d8d` | No: 37 commits before `36227fd`; different current revision |
| `2026-10-17/spa-site-optimized/regex-compile-results.json` | Regex construction only: 0.327 -> 0.066 ms and 0.442 -> 0.112 ms per registry | No: startup component at an old candidate |
| `2026-10-16/spa-storage-index/README.md` | None ("No isolated before/after storage-index number was measured") | No |
| `2026-12-02/schedulers-local` | None | No: BFS vs best-first, not a baseline/current pair |

The only archived stage split is the 2026-10-19 extractor timing. It measured
extraction at 10.151 ms (baseline) vs 11.383 ms (`6b33d8d`), +12.1%, and its
README states that this is about 1.2 ms of the ~4.7 ms wall-clock difference,
with the remaining ~3.5 ms in crawl, storage/deduplication, report writing and
startup, "not attributable without a profiler". That was a different current
revision and a different day.

**For the batch C pair, the archive has no per-stage data at all:
not attributable from the archive.** The per-invocation aggregate data is
mined in section 2.

## 2. Credibility: is +22.8% distinguishable from run-to-run noise?

Batch C is six invocations x 30 seeded pairs, fixed binaries, alternating
shuffled order, pre-registered seeds and rule, same-day pairing. Derived from
the archived raw runs:

| Invocation | Seed | p95 delta | Median delta (derived from raw runs) | RSS max delta |
|---|---|---:|---:|---:|
| invocation01 | 2026120901 | +31.4% | +24.0% | +11.9% |
| invocation02 | 2026120902 | +21.1% | +22.0% | +14.1% |
| invocation03 | 2026120903 | +21.6% | +28.7% | +8.4% |
| invocation04 | 2026120904 | +17.6% | +21.6% | +12.1% |
| invocation05 | 2026120905 | +24.2% | +27.5% | +8.8% |
| invocation06 | 2026120906 | +23.2% | +24.6% | +13.4% |

Across invocations, baseline p95 is 30.38 +/- 0.89 ms (CV 2.9%) and current p95
37.39 +/- 0.68 ms (CV 1.8%); medians are even tighter (CV 1.6% / 1.1%). Raw run
ranges are 24.4..34.5 ms (baseline) and 31.0..39.6 ms (current): the two
distributions barely overlap, and the slowest baseline run is faster than most
current runs.

Assessment: **the regression is real and distinguishable from run-to-run
noise** - the pooled CI excludes zero by a wide margin, 5 of 6 invocations
exceed +20% on p95 and all 6 exceed +20% on the median, and RSS median +16.6%
is consistent across invocations. The whole distribution shifted, not just the
tail. **But the exact magnitude is not tightly determined**: the CI is ~10
points wide and its lower bound (+18.5%) is below the +20% line, so "fails
+20%" is credible but not certain at 95%. The cross-batch comparison with the
October pool at `6b33d8d` (+15.2%, CI +12.2..+18.5) is suggestive of an increase
between `6b33d8d` and `36227fd` (absolute baseline p95 is nearly identical,
31.1 vs 30.4 ms), but cross-day/cross-batch comparisons are not controlled and
I make no attribution from it.

## 3. Targeted stage-level measurements (no builds)

**Builds were not needed and not run.** `/tmp` started at ~4.4 GiB free, but
during this session its usage rose from 3.4 to 6.2 GiB (`shared-target`, a
Cargo target shared with other sessions, alone accounts for 4.9 GiB): `/tmp`
reached 80% and the user's tmpfs quota was exhausted (a 1 KiB write failed
with `Disk quota exceeded`). Per the task rule I stopped before any build and
reused the fixed batch C binaries instead, which is strictly better than
rebuilding.

Method (scratch scripts under `/var/tmp`, not committed):

- Regenerated the `site` fixture with the repository's own
  `make_site_fixture`: 120 pages, fixture SHA-256
  `0c5087cf802db6baaa341f099ef03a19dba4a5a3db7807bd2dd8f708e0b6f45d`,
  identical to batch C's recorded `fixture_sha256`.
- Served it on loopback with the same parameters as the harness (depth 2,
  concurrency 4, zero delay). Under depth 2 the 120-page fixture yields
  **14 HTTP GETs per scan** (server-side count), which is why startup is a
  large share of a ~30 ms run.
- Timestamped requests server-side to split a run into
  startup-to-first-request / fetch window / post-fetch (extraction backlog +
  store + report + exit). Alternating runs, medians.
- Read the current binary's own `--progress json` stage events (the baseline
  binary predates that flag).
- Ablation: same crawl graph and request count, but JS assets served empty.

120-page site fixture, medians (n = 15 pairs unless noted):

| Quantity | Baseline | Current | Delta |
|---|---:|---:|---:|
| Total wall | 29.99 ms | 38.41 ms | **+8.43 ms** |
| Startup -> first GET | 11.76 ms | 13.85 ms | **+2.09 ms** |
| Fetch window (first -> last GET) | 5.20 ms | 5.39 ms | +0.19 ms |
| Post-fetch (extract + store + report + exit) | 12.35 ms | 18.97 ms | **+6.62 ms** |
| Child CPU user | 26.7 ms | 39.4 ms | +12.7 ms |
| Child CPU sys | 10.2 ms | 12.1 ms | +1.9 ms |
| 1-page scan total (n = 20) | 12.44 ms | 15.11 ms | +2.67 ms |
| `--version` (n = 100) | 1.861 ms | 1.903 ms | +0.042 ms |
| `--help` (n = 100) | 1.656 ms | 1.815 ms | +0.159 ms |

Current binary's stage events (n = 10, external timestamps): fetch completes
~7.1 ms after stage start, static-extract ~13.0 ms later, store ~0.02 ms after
static-extract. **Storage is negligible; extraction dominates the long tail.**

Ablation (n = 15 pairs each): full fixture +6.62 ms (+22.2%); empty-JS
+3.69 ms (+22.9%). JS extraction therefore accounts for ~2.9 ms (about 44% of
the delta); ~3.7 ms remains, which includes the ~2 ms bootstrap cost, HTML
extraction, store and report.

## 4. Attribution

**Attributed (measured on the exact binaries):**

- Fetch/crawl: **not the driver** (+0.19 ms; the fetch window is unchanged).
- Scan bootstrap between CLI parse and first request: **~2.1 ms** (the
  `--version`/`--help` startup itself is unchanged, so this is runtime /
  registry / storage initialization, not binary loading or dynamic linking).
- Post-fetch processing: **dominant, ~6.6 ms**; within it, extraction, not
  storage (store stage ~0.02 ms).
- JS extraction: **~2.9 ms** of the ~6.6 ms ablation delta. The empty-JS
  variant still regresses +22.9%, so the extra cost is **broad, not
  exclusively JS or swc**.

**Not attributed:**

- The specific extractor(s) or crate: there is no per-extractor data for
  `36227fd`, and no profiler is available (`perf`, `strace`, `ltrace`,
  `valgrind` are all absent; only `gdb` is installed).
- `swc_core` 82.2.0 -> 85.1.1 causality: plausible for the JS share,
  **untested**.
- Storage: no evidence of cost.
- Anything at all from the archive itself: **not attributable from the
  archive** (section 1).

**Confidence:** high that the regression is real and not network-bound;
medium on the ~2 ms bootstrap / ~4-6 ms extraction split (single session,
shared host, medians of 15-20 runs); medium on the JS share (one ablation on
the exact binaries); low on any specific crate or extractor.

## 5. Recommendation

- **Do not re-measure to pass.** The measurement is sound and pre-registered;
  re-running until the CI upper bound clears +20% would be optional stopping.
- **Fix or accept is an owner decision, but the regression should not be
  silently accepted.** The cheapest next step is instrumentation, not a
  bisect: the pipeline already emits stage events, so opt-in per-extractor
  timings (or gdb stack sampling, since `perf` is unavailable) would close the
  remaining gap.
- Concrete leads, in order: (1) scan bootstrap, ~2 ms fixed cost;
  (2) extraction, ~4-6 ms, of which JS ~2.9 ms. A single-package
  `swc_core` 82.2.0 build (one targeted build, if disk space is available)
  would test the dependency hypothesis directly.
- If the owner decides the added detection value of v0.2.2 justifies the cost,
  accept it as a documented exception; otherwise keep the performance checkbox
  unchecked and treat this as a known regression to fix.
