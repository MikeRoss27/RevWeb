#!/usr/bin/env python3
"""Compare crawler strategies on one deterministic, loopback-only fixture."""
from __future__ import annotations

import argparse
import functools
import hashlib
import http.server
import json
import os
import pathlib
import platform
import random
import statistics
import subprocess
import tempfile
import threading
from datetime import datetime, timezone

from benchmark_performance import ROOT, make_site_fixture, percentile95


STRATEGIES = ("bfs", "best-first")


def digest(path: pathlib.Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def ordered_pairs(count: int, seed: int) -> list[tuple[str, str]]:
    orders = [STRATEGIES if index % 2 == 0 else STRATEGIES[::-1] for index in range(count)]
    random.Random(seed).shuffle(orders)
    return orders


def make_fixture(directory: pathlib.Path, pages: int) -> None:
    make_site_fixture(directory, pages)
    page_files = [path for path in directory.glob("*/*")
                  if path.is_file() and path.name.isdecimal()]
    # The shared fixture stores page zero at index.html, while adjacent
    # pages generate links to the numbered account route.
    for path in page_files:
        body = path.read_text(encoding="utf-8")
        corrected = body.replace('href="/account/0"', 'href="/"')
        if corrected != body:
            path.write_text(corrected, encoding="utf-8")
    # Give the seed links across the site. Locally connected pages in the
    # shared fixture alone would leave most pages beyond the depth budget.
    landings = sorted((path for path in page_files if int(path.name) % 4 == 0),
                      key=lambda path: int(path.name))
    links = "".join(f'<a href="/{path.relative_to(directory).as_posix()}">Section {path.name}</a>'
                    for path in landings)
    index = directory / "index.html"
    index.write_text(index.read_text(encoding="utf-8").replace("</nav>", links + "</nav>"),
                     encoding="utf-8")


class FixtureServer(http.server.ThreadingHTTPServer):
    def __init__(self, directory: pathlib.Path, requests: list[tuple[str, str, int]]):
        class Handler(http.server.SimpleHTTPRequestHandler):
            def guess_type(self, path: str) -> str:
                if pathlib.Path(path).name.isdecimal():
                    return "text/html"
                return super().guess_type(path)

            def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
                requests.append((self.command, self.path, int(code)))

            def log_message(self, *_args) -> None:
                pass

        super().__init__(("127.0.0.1", 0), functools.partial(Handler, directory=directory))


def scanner_env() -> dict[str, str]:
    excluded = {"http_proxy", "https_proxy", "all_proxy", "no_proxy", "rust_log"}
    return {
        key: value
        for key, value in os.environ.items()
        if not key.upper().startswith("WEBREV_") and key.lower() not in excluded
    }


def measured_scan(
    scanner: pathlib.Path,
    launcher: pathlib.Path,
    report: pathlib.Path,
    fixture_url: str,
    strategy: str,
    budget: int,
    requests: list[tuple[str, str, int]],
    known_paths: set[str],
) -> dict:
    requests.clear()
    command = [
        str(launcher), str(scanner), "static", "--seed", fixture_url, "--scope", "127.0.0.1",
        "--crawler-strategy", strategy, "--max-pages", str(budget), "--max-depth", "4",
        "--max-concurrency", "4", "--delay-min-ms", "0", "--delay-max-ms", "0",
        "--report", str(report),
    ]
    load_before = os.getloadavg()[0]
    measurement = json.loads(subprocess.check_output(command, text=True, env=scanner_env()))
    load_after = os.getloadavg()[0]
    if measurement["exit_code"] != 0:
        raise RuntimeError(f"{strategy} exited with code {measurement['exit_code']}")
    document = json.loads(report.read_text(encoding="utf-8"))
    report.unlink()
    paths = sorted({path for _, path, _ in requests})
    unexpected = set(paths) - known_paths
    if len(paths) != len(requests) or len(paths) != budget or unexpected:
        raise RuntimeError(
            f"{strategy} requested {len(paths)} unique and {len(requests)} total "
            f"resources at budget {budget}, unexpected paths {sorted(unexpected)}"
        )
    if any(method != "GET" or status != 200 for method, _, status in requests):
        raise RuntimeError(f"{strategy} did not complete all fixture GETs successfully")
    if not document["findings"] or not document["endpoints"]:
        raise RuntimeError(f"{strategy} produced an empty report")
    if measurement["wall_seconds"] <= 0 or measurement["max_rss_kib"] <= 0:
        raise RuntimeError(f"{strategy} produced an invalid timing or RSS measurement")
    return {
        "strategy": strategy,
        **measurement,
        "loadavg_1m_before": load_before,
        "loadavg_1m_after": load_after,
        "requests": len(requests),
        "html_pages": sum(not path.endswith(".js") for path in paths),
        "scripts": sum(path.endswith(".js") for path in paths),
        "path_set_sha256": hashlib.sha256("\n".join(paths).encode()).hexdigest(),
        "findings": len(document["findings"]),
        "endpoints": len(document["endpoints"]),
    }


def pair_summary(rows: list[dict]) -> dict:
    result = {}
    for strategy in STRATEGIES:
        sample = [row for row in rows if row["strategy"] == strategy]
        times = [row["wall_seconds"] for row in sample]
        peaks = [row["max_rss_kib"] for row in sample]
        result[strategy] = {
            "runs": len(sample),
            "wall_seconds_median": statistics.median(times),
            "wall_seconds_p95": percentile95(times),
            "peak_rss_kib_median": statistics.median(peaks),
            "peak_rss_kib_max": max(peaks),
            "html_pages": sorted({row["html_pages"] for row in sample}),
            "scripts": sorted({row["scripts"] for row in sample}),
            "findings": sorted({row["findings"] for row in sample}),
            "endpoints": sorted({row["endpoints"] for row in sample}),
            "distinct_path_sets": len({row["path_set_sha256"] for row in sample}),
        }
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=pathlib.Path)
    parser.add_argument("--build-profile", required=True)
    parser.add_argument("--pairs", type=int, default=20)
    parser.add_argument("--pages", type=int, default=120)
    parser.add_argument("--budget", type=int, default=96)
    parser.add_argument("--seed", type=int, default=20261202)
    parser.add_argument("--output", required=True, type=pathlib.Path)
    args = parser.parse_args()
    if platform.system() != "Linux":
        parser.error("this runner reports Linux wait4 RSS in KiB")
    if args.pairs < 2 or not 16 <= args.budget < args.pages:
        parser.error("require at least two pairs and 16 <= budget < pages")

    scanner = args.binary.resolve(strict=True)
    scanner_hash = digest(scanner)
    start = datetime.now(timezone.utc).isoformat()
    repo_head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    dirty = bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT).strip())
    with tempfile.TemporaryDirectory(prefix="webrev-schedulers-") as name:
        temp = pathlib.Path(name)
        fixture = temp / "fixture"
        make_fixture(fixture, args.pages)
        files = sorted(path for path in fixture.rglob("*") if path.is_file())
        fixture_hash = hashlib.sha256("\n".join(
            f"{path.relative_to(fixture).as_posix()} {digest(path)}" for path in files
        ).encode()).hexdigest()
        known_paths = {
            "/" + path.relative_to(fixture).as_posix()
            for path in files if path.suffix == ".js" or path.name.isdecimal()
        } | {"/"}
        launcher = temp / "measure"
        subprocess.run(["cc", "-O2", "-Wall", "-Wextra", "-Werror",
                        str(ROOT / "scripts" / "measure_process.c"), "-o", str(launcher)],
                       check=True)
        requests: list[tuple[str, str, int]] = []
        rows: list[dict] = []
        with FixtureServer(fixture, requests) as server:
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            url = f"http://127.0.0.1:{server.server_port}/"
            scan = functools.partial(measured_scan, scanner, launcher, temp / "report.json", url,
                                     budget=args.budget, requests=requests, known_paths=known_paths)
            try:
                for strategy in STRATEGIES * 2:
                    scan(strategy)
                for pair, order in enumerate(ordered_pairs(args.pairs, args.seed), start=1):
                    for position, strategy in enumerate(order, start=1):
                        rows.append({"pair": pair, "position": position, **scan(strategy)})
            finally:
                server.shutdown()
                worker.join()
    if digest(scanner) != scanner_hash:
        raise RuntimeError("scanner binary changed during measurement")
    result = {
        "schema": 1,
        "started_utc": start,
        "source": {"checkout_head_at_run": repo_head, "checkout_dirty_at_run": dirty,
                   "binary_sha256": scanner_hash, "build_profile_reported": args.build_profile},
        "environment": {"os": platform.platform(), "cpu_count": os.cpu_count(),
                        "python": platform.python_version(),
                        "rustc_at_run": subprocess.check_output(["rustc", "-V"], text=True).strip()},
        "fixture": {"sha256": fixture_hash, "html_pages": args.pages,
                    "files": len(files), "request_budget": args.budget,
                    "max_depth": 4, "concurrency": 4, "delay_ms": 0, "scope": "127.0.0.1"},
        "method": {"pairs": args.pairs, "order_seed": args.seed, "warmups_per_strategy": 2,
                   "p95": "nearest rank", "rss": "native wait4 ru_maxrss (KiB, Linux)"},
        "summaries": pair_summary(rows),
        "raw_runs": rows,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result["summaries"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
