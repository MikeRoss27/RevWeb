import contextlib
import io
import random
import unittest

import benchmark_pool
from benchmark_performance import percentile95


def invocation(name, base, cur, base_rss=19000, cur_rss=21000, max_load=1.0, failures=0):
    return {"name": name, "max_load": max_load, "failures": failures,
            "time": {"baseline": base, "current": cur},
            "rss": {"baseline": [base_rss] * len(base), "current": [cur_rss] * len(cur)}}


def noisy(seed, factor, n=30, spread=0.15):
    rng = random.Random(seed)
    return [0.075 * factor * (1 + rng.uniform(-spread, spread)) for _ in range(n)]


class BootstrapTests(unittest.TestCase):
    def correlated(self, count=4, n=30):
        rng = random.Random(11)
        invs = []
        for k in range(count):
            base = [0.075 * (1 + rng.uniform(-0.5, 0.5)) for _ in range(n)]
            cur = [b * 1.15 + rng.uniform(-0.0005, 0.0005) for b in base]
            invs.append(invocation(f"i{k}", base, cur))
        return invs

    def test_constant_ratio_gives_a_degenerate_interval(self):
        invs = [invocation(f"i{k}", [1.0] * 30, [1.1] * 30) for k in range(3)]
        low, high = benchmark_pool.bootstrap(invs, percentile95)
        self.assertAlmostEqual(low, 10.0, places=6)
        self.assertAlmostEqual(high, 10.0, places=6)

    def test_fixed_seed_is_deterministic(self):
        invs = [invocation(f"i{k}", noisy(k, 1.0), noisy(k + 50, 1.15)) for k in range(4)]
        first = benchmark_pool.bootstrap(invs, percentile95)
        second = benchmark_pool.bootstrap(invs, percentile95)
        self.assertEqual(first, second)
        self.assertLess(first[0], first[1])

    def test_interval_brackets_the_point_estimate(self):
        invs = [invocation(f"i{k}", noisy(k, 1.0), noisy(k + 50, 1.15)) for k in range(5)]
        low, high = benchmark_pool.bootstrap(invs, percentile95)
        point = benchmark_pool._ratio_percent(invs, percentile95)
        self.assertLessEqual(low, point)
        self.assertGreaterEqual(high, point)


    def test_default_estimator_reproduces_the_pinned_interval(self):
        # Pin of the pre-`--paired` estimator on this fixture: the default path
        # must stay byte-identical for comparability with archived results.
        invs = [invocation(f"i{k}", noisy(k, 1.0), noisy(k + 50, 1.15)) for k in range(4)]
        self.assertEqual(benchmark_pool.bootstrap(invs, percentile95),
                         (14.505390438194276, 18.19579301524159))
        self.assertEqual(benchmark_pool.bootstrap(invs, percentile95, paired=False),
                         benchmark_pool.bootstrap(invs, percentile95))

    def test_paired_mode_is_deterministic(self):
        invs = [invocation(f"i{k}", noisy(k, 1.0), noisy(k + 50, 1.15)) for k in range(4)]
        self.assertEqual(benchmark_pool.bootstrap(invs, percentile95, paired=True),
                         benchmark_pool.bootstrap(invs, percentile95, paired=True))

    def test_paired_interval_is_tighter_on_correlated_pairs(self):
        invs = self.correlated()
        unpaired = benchmark_pool.bootstrap(invs, percentile95)
        paired = benchmark_pool.bootstrap(invs, percentile95, paired=True)
        self.assertLessEqual(paired[1] - paired[0], unpaired[1] - unpaired[0])
        self.assertLess(paired[1] - paired[0], (unpaired[1] - unpaired[0]) / 2)

    def test_paired_interval_brackets_the_point_estimate(self):
        invs = self.correlated()
        low, high = benchmark_pool.bootstrap(invs, percentile95, paired=True)
        point = benchmark_pool._ratio_percent(invs, percentile95)
        self.assertLessEqual(low, point)
        self.assertGreaterEqual(high, point)

    def test_confidence_widens_the_interval_monotonically(self):
        invs = [invocation(f"i{k}", noisy(k, 1.0), noisy(k + 50, 1.15)) for k in range(5)]
        widths = []
        for confidence in (0.80, 0.95, 0.975):
            low, high = benchmark_pool.bootstrap(invs, percentile95, confidence=confidence)
            widths.append(high - low)
        self.assertLess(widths[0], widths[1])
        self.assertLess(widths[1], widths[2])

    def test_confidence_must_be_between_zero_and_one(self):
        invs = [invocation("i", [1.0] * 30, [1.1] * 30)]
        for confidence in (0.0, 1.0, -0.5, 1.5):
            with self.assertRaises(ValueError):
                benchmark_pool.bootstrap(invs, percentile95, confidence=confidence)

    def test_paired_mode_rejects_mismatched_run_counts(self):
        inv = invocation("broken", [1.0] * 30, [1.0] * 29)
        with self.assertRaisesRegex(ValueError, "30 baseline and 29 current"):
            benchmark_pool.bootstrap([inv], percentile95, paired=True)
        # The unpaired estimator does not need equal counts.
        benchmark_pool.bootstrap([inv], percentile95)


class JudgeTests(unittest.TestCase):
    def make(self, factor, count=4, **kwargs):
        return [invocation(f"i{k}", noisy(k, 1.0), noisy(k + 50, factor), **kwargs)
                for k in range(count)]

    def test_pass_when_estimate_and_upper_bound_are_inside(self):
        report = benchmark_pool.judge(self.make(1.05))
        self.assertEqual(report["verdict"], "pass")
        self.assertLess(report["p95_percent"]["ci95"][1], 20.0)

    def test_fail_when_estimate_exceeds_the_limit(self):
        report = benchmark_pool.judge(self.make(1.40))
        self.assertEqual(report["verdict"], "fail")

    def test_not_demonstrated_when_only_the_upper_bound_exceeds(self):
        # A small noisy pool: estimate below the limit, interval reaching above it.
        invs = [invocation(f"i{k}", noisy(k, 1.0, spread=0.6), noisy(k + 50, 1.17, spread=0.6))
                for k in range(3)]
        report = benchmark_pool.judge(invs)
        self.assertEqual(report["verdict"], "not_demonstrated")
        self.assertLessEqual(report["p95_percent"]["estimate"], 20.0)
        self.assertGreater(report["p95_percent"]["ci95"][1], 20.0)

    def test_loaded_invocations_are_excluded_and_listed(self):
        invs = self.make(1.05) + [invocation("loaded", noisy(9, 1.0), noisy(10, 3.0), max_load=9.0)]
        report = benchmark_pool.judge(invs)
        self.assertEqual(report["invocations_clean"], 4)
        self.assertEqual([e["name"] for e in report["excluded"]], ["loaded"])
        self.assertEqual(report["verdict"], "pass")

    def test_failed_runs_exclude_the_invocation(self):
        invs = self.make(1.05) + [invocation("broken", noisy(9, 1.0), noisy(10, 1.0), failures=1)]
        self.assertEqual(benchmark_pool.judge(invs)["invocations_clean"], 4)

    def test_too_few_invocations_or_runs_is_insufficient(self):
        self.assertEqual(benchmark_pool.judge(self.make(1.05, count=2))["verdict"], "insufficient")
        short = [invocation(f"i{k}", noisy(k, 1.0, n=10), noisy(k + 50, 1.05, n=10)) for k in range(3)]
        self.assertEqual(benchmark_pool.judge(short)["verdict"], "insufficient")

    def test_rss_max_over_the_limit_fails(self):
        report = benchmark_pool.judge(self.make(1.0, cur_rss=26000))
        self.assertEqual(report["verdict"], "fail")

    def test_anomalous_baseline_is_flagged_not_dropped(self):
        invs = self.make(1.05, count=4)
        invs.append(invocation("cold", noisy(7, 1.0), noisy(8, 1.05), base_rss=14000))
        report = benchmark_pool.judge(invs)
        self.assertEqual(report["anomalous_baseline_invocations"], ["cold"])
        self.assertEqual(report["invocations_clean"], 5)

    def test_legacy_count_reports_single_invocation_overshoots(self):
        report = benchmark_pool.judge(self.make(1.05))
        self.assertEqual(report["legacy_criterion"]["of"], 4)
        self.assertIn("verdict:", benchmark_pool.render(report))


    def test_default_report_has_no_opt_in_metadata(self):
        report = benchmark_pool.judge(self.make(1.05))
        self.assertNotIn("paired", report)
        self.assertNotIn("confidence", report)
        self.assertIn("ci95", report["p95_percent"])
        self.assertIn("95% CI", benchmark_pool.render(report))

    def test_paired_and_confidence_are_reported(self):
        report = benchmark_pool.judge(self.make(1.05), paired=True, confidence=0.975)
        self.assertTrue(report["paired"])
        self.assertEqual(report["confidence"], 0.975)
        self.assertIn("ci", report["p95_percent"])
        self.assertNotIn("ci95", report["p95_percent"])
        text = benchmark_pool.render(report)
        self.assertIn("97.5% CI", text)
        self.assertIn("resampling: paired", text)
        self.assertIn("confidence: 97.5%", text)

    def test_cli_rejects_out_of_range_confidence(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                benchmark_pool.main(["results.json", "--confidence", "1.5"])


if __name__ == "__main__":
    unittest.main()
