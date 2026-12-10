#!/usr/bin/env python3
"""Pool several paired benchmark invocations and judge them with an interval.

A single 30-run p95 is the 29th of 30 values and swings by about 15 points on the
same binaries, so the performance criterion in goal.md is applied to a pool of
clean invocations together with a two-level bootstrap confidence interval:
invocations are resampled first, then the runs inside each drawn invocation.

Usage: benchmark_pool.py RESULTS.json... [--max-load 4] [--paired]
       [--confidence 0.95] [--output POOLED.json]
Also reachable as `benchmark_performance.py pool ...`.

The default estimator is unpaired and kept for comparability with the archived
results. `--paired` resamples the baseline/current runs of a pair together
(still invocations first, then pairs inside each drawn invocation); it is
tighter when the pairing is real. `--confidence` changes the interval level,
e.g. 0.975 for a two-look multiplicity correction.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import random
import statistics
import sys

from benchmark_performance import percentile95

SEED = 20261019
ITERATIONS = 2000
CONFIDENCE = 0.95
MIN_INVOCATIONS = 3
MIN_RUNS = 90
P95_LIMIT = 20.0
RSS_LIMIT = 25.0
ANOMALY_FRACTION = 0.15


def load_invocation(path: pathlib.Path) -> dict:
    """Read one results.json into the shape the pooling code works on."""
    data = json.loads(path.read_text())
    rows = data["raw_runs"]
    return {
        "name": path.name,
        "seed": data.get("seed"),
        # The protocol excludes an invocation when the 1-minute load reached 4
        # at any point during it: keep the per-run samples taken before and
        # after each scan, and the continuous sampler when the invocation has
        # one, and take their maximum.
        "max_load": max(
            [r["loadavg_1m_after"] for r in rows]
            + [r.get("loadavg_1m_before", 0.0) for r in rows]
            + (data.get("load_samples_1m", {}).get("samples") or [])),
        "failures": sum(r["exit_code"] != 0 for r in rows),
        "time": {rev: [r["wall_seconds"] for r in rows if r["revision"] == rev]
                 for rev in ("baseline", "current")},
        "rss": {rev: [r["max_rss_kib"] for r in rows if r["revision"] == rev]
                for rev in ("baseline", "current")},
    }


def _flatten(invocations: list[dict], key: str, rev: str) -> list[float]:
    return [v for inv in invocations for v in inv[key][rev]]


def _pairs(inv: dict, key: str) -> list[tuple[float, float]]:
    """Baseline/current runs of one invocation, kept together for pairing.

    The runner records no explicit pair id: each revision gets the same number
    of runs against the same fixture and seed, so the i-th run of each revision
    is the i-th pair.
    """
    base = inv[key]["baseline"]
    cur = inv[key]["current"]
    if len(base) != len(cur):
        raise ValueError(
            f"invocation {inv['name']}: {len(base)} baseline and {len(cur)} current "
            f"{key} runs cannot be paired")
    return list(zip(base, cur))


def _ratio_percent(invocations: list[dict], stat) -> float:
    base = stat(_flatten(invocations, "time", "baseline"))
    cur = stat(_flatten(invocations, "time", "current"))
    return (cur / base - 1) * 100


def bootstrap(invocations: list[dict], stat, seed: int = SEED,
              iterations: int = ITERATIONS, confidence: float = CONFIDENCE,
              key: str = "time", paired: bool = False) -> tuple[float, float]:
    """Two-level percentile bootstrap of `stat(current) / stat(baseline) - 1`.

    With `paired`, a pair drawn inside an invocation contributes both its
    baseline and its current run, instead of resampling the two revisions
    independently. The default path consumes the same random draws as before,
    so archived intervals reproduce exactly.
    """
    if not 0 < confidence < 1:
        raise ValueError(f"confidence must be between 0 and 1, got {confidence}")
    rng = random.Random(seed)
    pairs = [_pairs(inv, key) for inv in invocations] if paired else []
    estimates = []
    for _ in range(iterations):
        drawn = [rng.randrange(len(invocations)) for _ in invocations]
        if paired:
            base_values: list[float] = []
            cur_values: list[float] = []
            for index in drawn:
                inv_pairs = pairs[index]
                for _ in inv_pairs:
                    base, cur = inv_pairs[rng.randrange(len(inv_pairs))]
                    base_values.append(base)
                    cur_values.append(cur)
            base = stat(base_values)
            cur = stat(cur_values)
        else:
            sample = []
            for index in drawn:
                inv = invocations[index]
                resampled = {key: {}}
                for rev in ("baseline", "current"):
                    values = inv[key][rev]
                    resampled[key][rev] = [values[rng.randrange(len(values))]
                                           for _ in values]
                sample.append(resampled)
            base = stat(_flatten(sample, key, "baseline"))
            cur = stat(_flatten(sample, key, "current"))
        estimates.append((cur / base - 1) * 100)
    estimates.sort()
    low = estimates[int((1 - confidence) / 2 * (iterations - 1))]
    high = estimates[int((1 + confidence) / 2 * (iterations - 1) + 0.5)]
    return low, high


def anomalous_baselines(invocations: list[dict]) -> list[str]:
    """Invocations whose baseline RSS median is >15% from the others' median."""
    medians = [statistics.median(inv["rss"]["baseline"]) for inv in invocations]
    flagged = []
    for index, inv in enumerate(invocations):
        others = medians[:index] + medians[index + 1:]
        if not others:
            continue
        reference = statistics.median(others)
        if abs(medians[index] / reference - 1) > ANOMALY_FRACTION:
            flagged.append(inv["name"])
    return flagged


def judge(invocations: list[dict], max_load: float = 4.0, paired: bool = False,
          confidence: float = CONFIDENCE) -> dict:
    clean = [i for i in invocations if i["max_load"] < max_load and i["failures"] == 0]
    excluded = [{"name": i["name"], "max_load": i["max_load"], "failures": i["failures"]}
                for i in invocations if i not in clean]
    runs = min((len(_flatten(clean, "time", rev)) for rev in ("baseline", "current")),
               default=0)
    report = {"invocations_total": len(invocations), "invocations_clean": len(clean),
              "excluded": excluded, "runs_per_revision": runs,
              "max_load_limit": max_load, "seed": SEED, "iterations": ITERATIONS}
    if len(clean) < MIN_INVOCATIONS or runs < MIN_RUNS:
        report["verdict"] = "insufficient"
        report["reason"] = (f"needs >= {MIN_INVOCATIONS} clean invocations and >= "
                            f"{MIN_RUNS} runs per revision, have {len(clean)} and {runs}")
        return report

    p95_low, p95_high = bootstrap(clean, percentile95, paired=paired,
                                 confidence=confidence)
    med_low, med_high = bootstrap(clean, statistics.median, paired=paired,
                                 confidence=confidence)
    rss_med_low, rss_med_high = bootstrap(clean, statistics.median, key="rss",
                                         paired=paired, confidence=confidence)
    p95 = _ratio_percent(clean, percentile95)
    rss_max = (max(_flatten(clean, "rss", "current"))
               / max(_flatten(clean, "rss", "baseline")) - 1) * 100
    # The default report keeps its historical "ci95" key so archived outputs
    # stay comparable; another confidence level gets a neutral "ci" key.
    interval_key = "ci95" if confidence == CONFIDENCE else "ci"
    report["p95_percent"] = {"estimate": p95, interval_key: [p95_low, p95_high]}
    report["median_time_percent"] = {"estimate": _ratio_percent(clean, statistics.median),
                                     interval_key: [med_low, med_high]}
    rss_median = (statistics.median(_flatten(clean, "rss", "current"))
                  / statistics.median(_flatten(clean, "rss", "baseline")) - 1) * 100
    report["rss_median_percent"] = {"estimate": rss_median,
                                    interval_key: [rss_med_low, rss_med_high]}
    if paired:
        report["paired"] = True
    if confidence != CONFIDENCE:
        report["confidence"] = confidence
    report["rss_max_percent"] = rss_max
    report["p95_ms"] = {rev: percentile95(_flatten(clean, "time", rev)) * 1000
                        for rev in ("baseline", "current")}
    report["anomalous_baseline_invocations"] = anomalous_baselines(clean)
    report["per_invocation_p95_percent"] = [
        {"name": i["name"], "seed": i.get("seed"),
         "p95_percent": _ratio_percent([i], percentile95)} for i in clean]
    report["legacy_criterion"] = {
        "invocations_over_limit": sum(
            row["p95_percent"] > P95_LIMIT for row in report["per_invocation_p95_percent"]),
        "of": len(clean)}

    if p95 > P95_LIMIT or rss_max > RSS_LIMIT:
        report["verdict"] = "fail"
    elif p95_high > P95_LIMIT:
        report["verdict"] = "not_demonstrated"
        report["reason"] = ("the estimate is within the limit but the upper bound of "
                            f"the {confidence * 100:g}% interval is above it")
    else:
        report["verdict"] = "pass"
    return report


def _interval(entry: dict) -> list[float]:
    """The interval of a report entry, under its historical or neutral key."""
    return entry["ci95"] if "ci95" in entry else entry["ci"]


def render(report: dict) -> str:
    lines = [f"invocations: {report['invocations_clean']} clean of "
             f"{report['invocations_total']}, {report['runs_per_revision']} runs per revision"]
    for item in report["excluded"]:
        lines.append(f"  excluded {item['name']}: load {item['max_load']:.1f}, "
                     f"{item['failures']} failure(s)")
    if report["verdict"] == "insufficient":
        lines.append(f"verdict: insufficient - {report['reason']}")
        return "\n".join(lines)
    if report.get("paired"):
        lines.append("resampling: paired (invocations, then pairs within each)")
    confidence = report.get("confidence", CONFIDENCE)
    if confidence != CONFIDENCE:
        lines.append(f"confidence: {confidence * 100:g}%")
    ci_label = f"{confidence * 100:g}% CI"
    p95, med = report["p95_percent"], report["median_time_percent"]
    p95_ci, med_ci = _interval(p95), _interval(med)
    rss = report["rss_median_percent"]
    rss_ci = _interval(rss)
    lines += [
        f"p95   {report['p95_ms']['baseline']:.1f} -> {report['p95_ms']['current']:.1f} ms: "
        f"{p95['estimate']:+.1f}% ({ci_label} {p95_ci[0]:+.1f}% .. {p95_ci[1]:+.1f}%), "
        f"limit +{P95_LIMIT:.0f}%",
        f"median time {med['estimate']:+.1f}% ({ci_label} {med_ci[0]:+.1f}% .. "
        f"{med_ci[1]:+.1f}%), indicative",
        f"RSS median {rss['estimate']:+.1f}% ({ci_label} {rss_ci[0]:+.1f}% .. "
        f"{rss_ci[1]:+.1f}%); RSS max {report['rss_max_percent']:+.1f}%, "
        f"limit +{RSS_LIMIT:.0f}%",
        f"legacy single-invocation p95 over limit: {report['legacy_criterion']['invocations_over_limit']}"
        f" of {report['legacy_criterion']['of']}",
    ]
    if report["anomalous_baseline_invocations"]:
        lines.append("anomalous baseline RSS: " + ", ".join(report["anomalous_baseline_invocations"]))
    lines.append(f"verdict: {report['verdict']}" + (f" - {report['reason']}" if "reason" in report else ""))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("results", nargs="+", type=pathlib.Path)
    ap.add_argument("--max-load", type=float, default=4.0)
    ap.add_argument("--paired", action="store_true",
                    help="resample baseline/current runs of a pair together "
                         "within each invocation")
    ap.add_argument("--confidence", type=float, default=CONFIDENCE,
                    help="confidence level of the bootstrap interval (default 0.95; "
                         "use 0.975 for a two-look multiplicity correction)")
    ap.add_argument("--output", type=pathlib.Path)
    args = ap.parse_args(argv)
    if not 0 < args.confidence < 1:
        ap.error("--confidence must be between 0 and 1")
    report = judge([load_invocation(p) for p in args.results], args.max_load,
                   paired=args.paired, confidence=args.confidence)
    print(render(report))
    if args.output:
        args.output.write_text(json.dumps(report, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
