# BFS and best-first on a local site

The runner serves 120 synthetic HTML pages and their assets on an ephemeral
`127.0.0.1` port. Its fixture starts with the existing site generator,
fixes links to the index and links every fourth page from the seed. The depth
limit is four, concurrency is four, and each scan fetches 96 resources with
zero configured delay. The HTTP server verifies successful GETs to distinct
fixture paths. The runner also records the HTML/JavaScript split, a hash of the
requested paths, findings, and endpoints.

Both strategies use one executable and identical scan options except for the
strategy. The scanner environment omits WebRev, proxy and logging overrides.
Each strategy has two warm-up runs. Twenty adjacent pairs follow,
with ten pairs in each order and a seeded shuffle of the pair order. The
native timing process starts a monotonic timer before fork and waits for the
scanner to exit. Its `wait4` peak RSS measures the scanner process, excluding the
fixture server and Python process. The nearest-rank p95 is reported with the
median. Per-run timings, RSS, system load and binary and fixture SHA-256 values
are recorded in [results.json](results.json). Verify the archived results with
`sha256sum -c SHA256SUMS` from this directory.

## Result

| Strategy | Median | p95 | Median peak RSS | Max peak RSS | HTML | JavaScript | Findings | Endpoints |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| BFS | 336.3 ms | 357.9 ms | 41,208 KiB | 41,856 KiB | 89 | 7 | 873 | 3 |
| Best-first | 374.3 ms | 481.0 ms | 41,376 KiB | 41,924 KiB | 85 | 11 | 881 | 3 |

All 40 measured runs completed and returned 96 unique fixture resources.
Downloaded path sets were stable within each strategy and differed across
strategies. Best-first reached four more scripts and four fewer HTML pages.
The best-first median was 11.3% higher and the p95 34.4% higher in this
series. Its highest peak RSS was 68 KiB higher. The observed one-minute
load was 6.02 to 6.50 on a host with 16 logical CPUs. Cargo builds had
finished before timing started. This is one descriptive series on a shared
host, with 20 measurements per strategy for the p95.

## Reproduce

Run on Linux with Python 3.11 or newer from the repository root.

```sh
cargo build --locked --bin webrev
python3 scripts/benchmark_schedulers.py \
  --binary target/debug/webrev --build-profile dev --pairs 20 --pages 120 \
  --budget 96 --seed 20261202 --output /tmp/webrev-schedulers.json
```

The measured executable is a fresh Cargo dev build from a dirty working tree.
The checkout HEAD in the results identifies the base commit and the executable
hash identifies the exact bytes used for both strategies. Rebuilding the base
commit by itself may produce a different binary. The test exercises a local
fixture without modeling production response times. Differences in the selected
resources contribute to the observed cost, even at the same request budget.
