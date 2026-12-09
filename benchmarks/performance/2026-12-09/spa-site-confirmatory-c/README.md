# Batch C: confirmatory pooled SPA performance measurement

Date: 2026-12-09. This file is the pre-registration of the batch and was
committed **before any measurement was run**. The PASS rule, the revisions,
the seeds and the commands below are frozen; they were not changed after
seeing results.

## Frozen PASS rule (owner decision, 2026-12-09)

> Batch C is the final confirmatory look. The performance checkbox is set only
> if the pooled 95% upper bound of the p95 ratio is <= +20% AND RSS max <= +25%,
> whatever batches A and B showed.

Applied literally to the output of `scripts/benchmark_pool.py`:

- PASS iff `p95_percent.ci95[1] <= 20.0` **and** `rss_max_percent <= 25.0`.
- The p95 point estimate and the legacy single-invocation p95 are reported for
  information; they do not decide the verdict.
- This is the final confirmatory look: the result is reported as it is, with no
  follow-up batch and no optional stopping. If the rule does not pass, the
  checkbox stays unchecked and the numbers are recorded in `goal.md`.

## Pinned revisions and environment

| Item | Value |
|---|---|
| Baseline (reference) | `61b843daf845946060abae026b43349170ff177b` (`61b843d`) |
| Current (measured) | `36227fd7c46b9041deeaeb1325b17ab480e9d41f` (`36227fd`, v0.2.2, `origin/main`) |
| Platform | Linux x86_64, 16 logical CPUs, rustc 1.98.1, cargo 1.98.1 |
| Profile | `site` fixture, 120 pages, 30 pairs (60 scans) per invocation |
| Invocations | 6, one fresh seed each |
| Binaries | fixed, built once, reused through `--baseline-bin` / `--current-bin` |
| Load gate | `--max-load 4`; an invocation is excluded if 1-minute load was >= 4 during it |

The measured current binary is built from `36227fd` in a **clean detached
worktree**, so "current binary from the exact current commit with a clean tree"
holds for the measured bytes. The runner checkout (this branch) sits at the
pre-registration commit; it differs from `36227fd` only by this README and
metadata-only edits in `scripts/benchmark_performance.py` /
`scripts/benchmark_pool.py` (no Rust source or manifest changes). Each
`results.json` therefore records both `current_commit` (runner checkout HEAD)
and `current_source_commit` (`36227fd`, the binary's source), plus the binary
SHA-256, the porcelain `git status`, and the load samples.

## Seeds (fresh, one per invocation)

These seeds were not used by any earlier archived batch (the earlier batches
used `20261016`, `2026101N` for A and `20261019NN` for B).

| Invocation | Seed |
|---|---|
| invocation01 | 2026120901 |
| invocation02 | 2026120902 |
| invocation03 | 2026120903 |
| invocation04 | 2026120904 |
| invocation05 | 2026120905 |
| invocation06 | 2026120906 |

Each seed is recorded here **and** in the `seed` field of the corresponding
`results.json`.

## Binary builds

`CARGO_TARGET_DIR=/tmp/opencode/shared-target`, `CARGO_BUILD_JOBS=2` (the host
has 16 logical CPUs but ~15 GiB RAM shared with other sessions), release
profile, only `webrev-cli` and its `webrev` binary. Disk space on the 7.7 GiB
`/tmp` tmpfs is checked with `df -h /tmp` before and after each build.

```sh
# Baseline, from a detached worktree at the pinned commit.
git worktree add --detach /tmp/opencode/wt-baseline-c 61b843daf845946060abae026b43349170ff177b
cp Cargo.lock /tmp/opencode/wt-baseline-c/Cargo.lock   # same rule as benchmark_performance.py
cd /tmp/opencode/wt-baseline-c
CARGO_TARGET_DIR=/tmp/opencode/shared-target CARGO_BUILD_JOBS=2 \
  cargo build --release -p webrev-cli --bin webrev
cp /tmp/opencode/shared-target/release/webrev /tmp/opencode/batch-c-bins/webrev-baseline-61b843d

# Current, from a detached worktree at the exact current commit.
git -C /tmp/opencode/wt-perf worktree add --detach /tmp/opencode/wt-current-c 36227fd7c46b9041deeaeb1325b17ab480e9d41f
cd /tmp/opencode/wt-current-c
CARGO_TARGET_DIR=/tmp/opencode/shared-target CARGO_BUILD_JOBS=2 \
  cargo build --release -p webrev-cli --bin webrev
cp /tmp/opencode/shared-target/release/webrev /tmp/opencode/batch-c-bins/webrev-current-36227fd
```

The baseline lockfile is the current one, copied before the build exactly as
`benchmark_performance.py` does when it builds the baseline itself; Cargo then
rewrites it for the baseline manifests.

Built binaries (fixed for all invocations, reused through `--baseline-bin` /
`--current-bin`):

| Binary | Source commit | SHA-256 | Size |
|---|---|---|---|
| `webrev-baseline-61b843d` | `61b843d` | `e1c80a7cd16b98701d9cb4320aa2e2aad2d9e8164689a2285eb606fe93cede6b` | 21,990,024 B |
| `webrev-current-36227fd` | `36227fd` | `d68df154e787292c28be8760984b11d6a288948a9605f324db29250c8d005206` | 24,031,136 B |

Disk: `/tmp` had 6.0 GiB free before the builds and 4.7 GiB after both
(shared `CARGO_TARGET_DIR`). Both build worktrees were at their pinned
commits; the only working-tree change was the deliberately copied
`Cargo.lock` in the baseline worktree (the current build worktree was clean).

Dependency note: the two manifests do not resolve to the same external
versions. After the baseline build its lock has 403 packages and the current
lock 411; 35 package entries differ, mostly the SWC family pinned by the
manifests (baseline `swc_core` 82.2.0, current 85.1.1), plus the local
workspace crates and packages added since `61b843d` (`clap_complete`,
`terminal_size`, `tokio-tungstenite`, `insta`, ...). This is inherent to
comparing the two pinned commits; it is recorded rather than hidden.

## Exact measurement commands

One invocation (repeated with `SEED` = the seed above and `NN` = 01..06):

```sh
python3 scripts/benchmark_performance.py \
  --baseline-ref 61b843daf845946060abae026b43349170ff177b \
  --baseline-bin /tmp/opencode/batch-c-bins/webrev-baseline-61b843d \
  --current-bin /tmp/opencode/batch-c-bins/webrev-current-36227fd \
  --current-source-commit 36227fd7c46b9041deeaeb1325b17ab480e9d41f \
  --profile site --pages 120 --runs 30 --seed SEED --max-load 4 \
  --output benchmarks/performance/2026-12-09/spa-site-confirmatory-c/invocationNN
```

Pooling (2 000 two-level bootstrap draws, seed 20261019, the tool's frozen
defaults):

```sh
python3 scripts/benchmark_pool.py \
  benchmarks/performance/2026-12-09/spa-site-confirmatory-c/invocation0{1..6}/results.json \
  --output benchmarks/performance/2026-12-09/spa-site-confirmatory-c/pooled-all-06.json
```

## Metadata recorded per invocation

Following the audit of the previous batch, every `results.json` records:
`current_commit`, `current_source_commit`, `worktree_dirty` and the full
`worktree_status_porcelain`, `seed`, `binaries.{baseline,current}.{path,sha256}`,
`load_samples_1m` (continuous 2-second samples with min/median/max), and
`loadavg_1m_before` / `loadavg_1m_after` for each of the 60 runs. The exclusion
rule uses the maximum of all those load samples.

## Results

To be appended after the six invocations and the pooling run.
