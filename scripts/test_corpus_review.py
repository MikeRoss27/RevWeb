import json
import tempfile
import unittest
from pathlib import Path

import corpus_review

FIXTURES = corpus_review.ROOT / "benchmarks" / "external-corpus" / "v2" / "fixtures"
CASES = FIXTURES / "cases.jsonl"
REVIEW_A = FIXTURES / "review-a.jsonl"
REVIEW_B = FIXTURES / "review-b.jsonl"


def write_jsonl(path, records):
    path.write_text("".join(json.dumps(record) + "\n" for record in records))


class SchemaTests(unittest.TestCase):
    def test_fixture_cases_and_reviews_validate(self):
        cases = corpus_review.load_cases([CASES])
        reviews = corpus_review.load_reviews(
            [REVIEW_A, REVIEW_B], {case["id"] for case in cases}
        )
        self.assertEqual(len(cases), 7)
        self.assertEqual(len(reviews), 14)

    def test_unknown_field_is_rejected(self):
        record = json.loads(CASES.read_text().splitlines()[0])
        record["detector_output"] = "DOM XSS: location.hash -> innerHTML"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cases.jsonl"
            write_jsonl(path, [record])
            with self.assertRaisesRegex(corpus_review.CorpusError, "unknown field"):
                corpus_review.load_cases([path])

    def test_bad_hash_and_date_are_rejected(self):
        record = json.loads(CASES.read_text().splitlines()[0])
        record["files"][0]["sha256"] = "not-a-hash"
        record["date"] = "09/12/2026"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cases.jsonl"
            write_jsonl(path, [record])
            with self.assertRaises(corpus_review.CorpusError) as caught:
                corpus_review.load_cases([path])
        message = str(caught.exception)
        self.assertIn("does not match", message)
        self.assertIn("ISO date", message)

    def test_duplicate_and_unsafe_ids_are_rejected(self):
        record = json.loads(CASES.read_text().splitlines()[0])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cases.jsonl"
            write_jsonl(path, [record, record])
            with self.assertRaisesRegex(corpus_review.CorpusError, "duplicate case id"):
                corpus_review.load_cases([path])
            unsafe = dict(record, id="../escape")
            write_jsonl(path, [unsafe])
            with self.assertRaisesRegex(corpus_review.CorpusError, "does not match"):
                corpus_review.load_cases([path])

    def test_path_traversal_is_rejected(self):
        record = json.loads(CASES.read_text().splitlines()[0])
        record["files"][0]["path"] = "../../etc/passwd"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cases.jsonl"
            write_jsonl(path, [record])
            with self.assertRaisesRegex(
                corpus_review.CorpusError, "unsafe relative path"
            ):
                corpus_review.load_cases([path])

    def test_unsupported_schema_keyword_is_refused(self):
        with self.assertRaisesRegex(
            corpus_review.CorpusError, "unsupported schema keyword"
        ):
            corpus_review.check_schema_keywords({"type": "string", "minmax": 1}, "$")


class ExportTests(unittest.TestCase):
    def test_packet_is_blind_and_copies_verified_sources(self):
        cases = corpus_review.load_cases([CASES])
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "packet"
            packet, template = corpus_review.export_packet(
                cases, FIXTURES / "sources", out
            )
            self.assertEqual(len(packet), len(cases))
            self.assertEqual(len(template), len(cases))
            for record in packet:
                self.assertFalse(
                    {"label", "rationale", "expected_output", "reviewer", "date"}
                    & set(record)
                )
                for entry in record["files"]:
                    copied = out / entry["packet_path"]
                    self.assertTrue(copied.is_file())
                    self.assertEqual(
                        corpus_review.sha256(copied.read_bytes()), entry["sha256"]
                    )
            manifest = json.loads((out / "packet-manifest.json").read_text())
            self.assertEqual(manifest["cases"], len(cases))
            self.assertEqual(
                len(manifest["files"]), sum(len(case["files"]) for case in cases)
            )
            for record in template:
                self.assertEqual(record["decision"], "")
                self.assertEqual(record["rationale"], "")

    def test_export_fails_when_a_source_hash_differs(self):
        cases = corpus_review.load_cases([CASES])
        with tempfile.TemporaryDirectory() as tmp:
            sources = Path(tmp) / "sources"
            target = sources / cases[0]["files"][0]["path"]
            target.parent.mkdir(parents=True)
            target.write_bytes(b"tampered\n")
            with self.assertRaisesRegex(corpus_review.CorpusError, "sha256"):
                corpus_review.export_packet([cases[0]], sources, Path(tmp) / "packet")

    def test_export_refuses_a_non_empty_output_directory(self):
        cases = corpus_review.load_cases([CASES])
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "packet"
            out.mkdir()
            (out / "stale.txt").write_text("stale")
            with self.assertRaisesRegex(corpus_review.CorpusError, "not empty"):
                corpus_review.export_packet(cases, FIXTURES / "sources", out)


class ImportTests(unittest.TestCase):
    def test_reviews_merge_and_sort(self):
        cases = corpus_review.load_cases([CASES])
        reviews = corpus_review.load_reviews(
            [REVIEW_A, REVIEW_B], {case["id"] for case in cases}
        )
        reviews.sort(key=lambda record: (record["id"], record["reviewer"]))
        self.assertEqual(len(reviews), 14)
        self.assertEqual(reviews[0]["id"], "fixture/dom-negative-1")
        self.assertEqual(
            {record["reviewer"] for record in reviews}, {"reviewer-a", "reviewer-b"}
        )

    def test_duplicate_reviewer_case_pair_is_rejected(self):
        cases = corpus_review.load_cases([CASES])
        with self.assertRaisesRegex(corpus_review.CorpusError, "duplicate review"):
            corpus_review.load_reviews(
                [REVIEW_A, REVIEW_A], {case["id"] for case in cases}
            )

    def test_unknown_case_and_bad_decision_are_rejected(self):
        cases = corpus_review.load_cases([CASES])
        record = json.loads(REVIEW_A.read_text().splitlines()[0])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "review.jsonl"
            write_jsonl(path, [dict(record, id="fixture/unknown")])
            with self.assertRaisesRegex(corpus_review.CorpusError, "unknown case id"):
                corpus_review.load_reviews([path], {case["id"] for case in cases})
            write_jsonl(path, [dict(record, decision="maybe")])
            with self.assertRaisesRegex(corpus_review.CorpusError, "is not one of"):
                corpus_review.load_reviews([path], {case["id"] for case in cases})

    def test_pasted_case_fields_are_rejected(self):
        cases = corpus_review.load_cases([CASES])
        record = json.loads(REVIEW_A.read_text().splitlines()[0])
        record["label"] = "positive"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "review.jsonl"
            write_jsonl(path, [record])
            with self.assertRaisesRegex(corpus_review.CorpusError, "unknown field"):
                corpus_review.load_reviews([path], {case["id"] for case in cases})


class KappaTests(unittest.TestCase):
    def setUp(self):
        self.cases = corpus_review.load_cases([CASES])
        self.reviews = corpus_review.load_reviews(
            [REVIEW_A, REVIEW_B], {case["id"] for case in self.cases}
        )

    def test_per_detector_values(self):
        result = corpus_review.kappa_by_detector(
            self.cases, self.reviews, "reviewer-a", "reviewer-b"
        )
        dom = result["by_detector"]["dom_xss_flow"]
        self.assertEqual(dom["cases"], 4)
        self.assertEqual(dom["both_positive"], 1)
        self.assertEqual(dom["both_negative"], 2)
        self.assertEqual(dom["a_positive_b_negative"], 1)
        self.assertAlmostEqual(dom["observed_agreement"], 0.75)
        self.assertAlmostEqual(dom["expected_agreement"], 0.5)
        self.assertAlmostEqual(dom["kappa"], 0.5)
        secrets = result["by_detector"]["secrets"]
        self.assertAlmostEqual(secrets["kappa"], 0.0)
        endpoint = result["by_detector"]["js_ast_endpoint"]
        self.assertIsNone(endpoint["kappa"])
        self.assertAlmostEqual(endpoint["expected_agreement"], 1.0)

    def test_non_binary_decisions_are_excluded_and_counted(self):
        reviews = [dict(record) for record in self.reviews]
        for record in reviews:
            if (
                record["id"] == "fixture/dom-negative-2"
                and record["reviewer"] == "reviewer-b"
            ):
                record["decision"] = "ambiguous"
        result = corpus_review.kappa_by_detector(
            self.cases, reviews, "reviewer-a", "reviewer-b"
        )
        dom = result["by_detector"]["dom_xss_flow"]
        self.assertEqual(dom["cases"], 3)
        self.assertEqual(dom["excluded_decisions"], {"ambiguous": 1})

    def test_no_pairs_gives_no_kappa(self):
        self.assertIsNone(corpus_review.cohen_kappa([]))
        result = corpus_review.kappa_by_detector(
            self.cases, [], "reviewer-a", "reviewer-b"
        )
        for entry in result["by_detector"].values():
            self.assertIsNone(entry.get("kappa"))


class CliTests(unittest.TestCase):
    def test_validate_command_succeeds_on_fixtures(self):
        self.assertEqual(
            corpus_review.main(
                [
                    "validate",
                    "--cases",
                    str(CASES),
                    "--reviews",
                    str(REVIEW_A),
                    str(REVIEW_B),
                ]
            ),
            0,
        )

    def test_validate_command_reports_a_bad_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cases.jsonl"
            path.write_text('{"id": "broken"}\n')
            self.assertEqual(corpus_review.main(["validate", "--cases", str(path)]), 2)


if __name__ == "__main__":
    unittest.main()
