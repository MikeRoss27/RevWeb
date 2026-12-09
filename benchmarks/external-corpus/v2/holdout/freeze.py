#!/usr/bin/env python3
"""Freeze (or re-check) the external-corpus held-out split.

The split is selected by family, never by individual snippet:

1. Every case of a family is reserved when
   ``sha256("webrev-holdout-v1:" + family) % 3 == 0``.
2. If that leaves a detector with no reserved family, the family with the
   smallest digest among that detector's families is reserved instead, so each
   detector keeps at least one held-out family.

Family names come from the pinned source manifests: a GHSA repository, an npm
package, a sak3y task category (the dataset has no project id), an SDC defect
family, a multi-file template, or a whole single-project source. The rule never
reads a label or a detector result.

    python3 benchmarks/external-corpus/v2/holdout/freeze.py
    python3 benchmarks/external-corpus/v2/holdout/freeze.py --check

``--check`` exits 1 if the committed manifest no longer matches the rule or the
pinned inputs.
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
MANIFEST = HERE / "manifest.json"
RULE_VERSION = "webrev-holdout-v1"
MODULUS = 3
RESERVED_BUCKET = 0
HOLDOUT_SOURCES = (
    "benchmarks/external-corpus/v1",
    "benchmarks/external-endpoints/wpt-fetch-v1",
    "benchmarks/external-secrets/sdc-v1",
    "benchmarks/external-domxss/multifile-v1",
    "benchmarks/external-domxss/multifile-negatives-v1",
    "benchmarks/external-candidates/swipe-v1",
)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_jsonl(path):
    return [
        json.loads(line)
        for line in Path(path).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def read_sums(path):
    sums = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            digest, name = line.split(maxsplit=1)
            sums[name.strip()] = digest
    return sums


def bucket(family):
    digest = hashlib.sha256(f"{RULE_VERSION}:{family}".encode("utf-8")).hexdigest()
    return int(digest, 16) % MODULUS


def case_digest(case_id, files):
    payload = {
        "id": case_id,
        "files": [
            {"path": f["path"], "sha256": f["sha256"]}
            for f in sorted(files, key=lambda f: f["path"])
        ],
    }
    return sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )


def collect():
    cases = []

    def add(case_id, workspace, source, family, label, files, detectors):
        cases.append(
            {
                "id": case_id,
                "workspace": workspace,
                "source": source,
                "family": family,
                "label": label,
                "detectors": detectors,
                "files": sorted(files, key=lambda f: f["path"]),
                "case_sha256": case_digest(case_id, files),
            }
        )

    # External corpus v1: the manifest already records every file hash.
    workspace = "benchmarks/external-corpus/v1"
    manifest = json.loads(
        (ROOT / workspace / "manifest.json").read_text(encoding="utf-8")
    )
    for record in manifest["cases"]:
        add(
            record["id"],
            workspace,
            record["source"],
            f"external-corpus-v1/{record['source']}:{record['group']}",
            record["label"],
            [{"path": f["path"], "sha256": f["sha256"]} for f in record["files"]],
            ["dom_xss_flow"],
        )

    # WPT Fetch: cases.jsonl has no label field; a non-null expected fragment is
    # the positive sample and null is the negative sample (5/5 and 4/4).
    workspace = "benchmarks/external-endpoints/wpt-fetch-v1"
    for base, cases_file, sums_file in (
        (Path(workspace), "cases.jsonl", "SHA256SUMS"),
        (Path(workspace) / "holdout", "holdout/cases.jsonl", "holdout/SHA256SUMS"),
    ):
        sums = read_sums(ROOT / base / "SHA256SUMS")
        for record in read_jsonl(ROOT / workspace / cases_file):
            path = (
                record["source"]
                if base.name != "holdout"
                else f"holdout/{record['source']}"
            )
            label = "positive" if record.get("expected_url_fragment") else "negative"
            add(
                f"wpt-fetch-v1/{path}",
                workspace,
                "wpt-fetch",
                "wpt-fetch-v1:fetch-api",
                label,
                [{"path": path, "sha256": sums[record["source"]]}],
                ["js_ast_endpoint", "js_regex_endpoint"],
            )

    # Security Defect Corpus: hashes and family are recorded per case.
    workspace = "benchmarks/external-secrets/sdc-v1"
    for record in read_jsonl(ROOT / workspace / "cases.jsonl"):
        add(
            record["id"],
            workspace,
            "sdc",
            f"sdc-v1:{record['family']}",
            record["label"],
            [{"path": record["path"], "sha256": record["sha256"]}],
            ["secrets"],
        )

    # Multi-file DOM XSS dataset: files are embedded as text.
    workspace = "benchmarks/external-domxss/multifile-v1"
    for record in read_jsonl(ROOT / workspace / "cases.jsonl"):
        files = [
            {"path": name, "sha256": sha256(body.encode("utf-8"))}
            for name, body in record["files"].items()
        ]
        add(
            record["id"],
            workspace,
            "multifile-domxss",
            f"multifile-v1:{record['source_id']}-{record['sink_id']}",
            record["label"],
            files,
            ["dom_xss_flow"],
        )

    workspace = "benchmarks/external-domxss/multifile-negatives-v1"
    for record in read_jsonl(ROOT / workspace / "cases.jsonl"):
        files = [
            {"path": name, "sha256": sha256(body.encode("utf-8"))}
            for name, body in record["files"].items()
        ]
        add(
            record["id"],
            workspace,
            "multifile-negatives",
            "multifile-negatives-v1:maintainer-authored",
            record["label"],
            files,
            ["dom_xss_flow"],
        )

    # SWIPE: file hashes are in inventory.json.
    workspace = "benchmarks/external-candidates/swipe-v1"
    inventory = json.loads(
        (ROOT / workspace / "inventory.json").read_text(encoding="utf-8")
    )
    hashes = {entry["path"]: entry["sha256"] for entry in inventory["files"]}
    for record in read_jsonl(ROOT / workspace / "cases.jsonl"):
        files = [
            {"path": f"files/{name}", "sha256": hashes[name]}
            for name in record["files"]
        ]
        add(
            record["id"],
            workspace,
            "swipe",
            "swipe-v1:artifact",
            record["label"],
            files,
            ["dom_xss_flow"],
        )

    return cases


def build():
    cases = collect()
    families = {}
    for case in cases:
        entry = families.setdefault(case["family"], {"detectors": set(), "cases": []})
        entry["detectors"].update(case["detectors"])
        entry["cases"].append(case["id"])
    reserved = {family for family in families if bucket(family) == RESERVED_BUCKET}
    reserved_by_fallback = []
    for detector in sorted({d for case in cases for d in case["detectors"]}):
        if any(detector in families[family]["detectors"] for family in reserved):
            continue
        candidates = [
            family for family in families if detector in families[family]["detectors"]
        ]
        chosen = min(
            candidates,
            key=lambda family: hashlib.sha256(
                f"{RULE_VERSION}:{family}".encode()
            ).hexdigest(),
        )
        reserved.add(chosen)
        reserved_by_fallback.append({"detector": detector, "family": chosen})
    reserved_cases = sorted(
        (case for case in cases if case["family"] in reserved),
        key=lambda case: (case["workspace"], case["id"]),
    )
    summary = {}
    for workspace in HOLDOUT_SOURCES:
        pool = [case for case in cases if case["workspace"] == workspace]
        held = [case for case in reserved_cases if case["workspace"] == workspace]
        summary[workspace] = {"cases_in_pool": len(pool), "cases_reserved": len(held)}
    return {
        "version": "external-corpus-holdout-v1",
        "frozen": "2026-12-09",
        "rule": {
            "family_digest": "sha256('webrev-holdout-v1:' + family)",
            "reserved_bucket": f"digest % {MODULUS} == {RESERVED_BUCKET}",
            "minimum_one_family_per_detector": True,
        },
        "family_basis": {
            "external-corpus-v1/ghsa": "repository",
            "external-corpus-v1/sak3y": "task category (the dataset has no project id)",
            "external-corpus-v1/npm": "npm package",
            "external-corpus-v1/pwnfunction": "whole project",
            "external-corpus-v1/domdig": "whole project",
            "wpt-fetch-v1": "whole upstream project",
            "sdc-v1": "defect family",
            "multifile-v1": "source/sink template",
            "multifile-negatives-v1": "whole maintainer-authored set",
            "swipe-v1": "whole artifact",
        },
        "reserved_by_fallback": reserved_by_fallback,
        "summary": summary,
        "cases": reserved_cases,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify the committed manifest instead of writing it",
    )
    args = parser.parse_args(argv)
    text = json.dumps(build(), indent=1, sort_keys=True) + "\n"
    if args.check:
        if not MANIFEST.is_file() or MANIFEST.read_text(encoding="utf-8") != text:
            print(f"{MANIFEST} is out of date", file=sys.stderr)
            return 1
        print(f"{MANIFEST} matches the frozen rule")
        return 0
    MANIFEST.write_text(text, encoding="utf-8")
    print(f"wrote {MANIFEST}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
