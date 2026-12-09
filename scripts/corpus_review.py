#!/usr/bin/env python3
"""Blind labelling kit for the external detector corpus.

The kit never shows detector output to a reviewer. ``export`` writes a review
packet from case records: source files plus metadata (id, repository, commit,
licence, detector), with labels, rationales and expected output removed.
``import`` validates completed review records, ``kappa`` measures reviewer
agreement per detector, and ``validate`` checks records against the v2 schema.

    python3 scripts/corpus_review.py validate --cases benchmarks/external-corpus/v2/fixtures/cases.jsonl
    python3 scripts/corpus_review.py export --cases cases.jsonl --source-root sources/ --out packet/
    python3 scripts/corpus_review.py import --cases cases.jsonl --review packet/review-a.jsonl --out labels.jsonl
    python3 scripts/corpus_review.py kappa --cases cases.jsonl --labels labels.jsonl --reviewer-a alice --reviewer-b bob

Only the Python standard library is used. The record schemas live in
``benchmarks/external-corpus/v2/schema/``; the validator implements the small
JSON Schema subset those files use and refuses a schema with any other keyword.
"""

import argparse
import datetime
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SCHEMA_DIR = ROOT / "benchmarks" / "external-corpus" / "v2" / "schema"

CASE_SCHEMA_FILE = "case-record.schema.json"
REVIEW_SCHEMA_FILE = "review-record.schema.json"

BINARY_DECISIONS = ("positive", "negative")
REVIEW_DECISIONS = (
    "positive",
    "negative",
    "ambiguous",
    "untested",
    "refused",
    "errored",
)
# Case labels that never enter binary metrics (see the v2 protocol README).
NON_BINARY_CASE_LABELS = ("ambiguous", "fixed", "background", "inconclusive")

SUPPORTED_SCHEMA_KEYWORDS = {
    "$schema",
    "$id",
    "title",
    "description",
    "type",
    "required",
    "properties",
    "additionalProperties",
    "enum",
    "pattern",
    "minLength",
    "minItems",
    "items",
    "format",
}
JSON_TYPES = {
    "object": dict,
    "array": list,
    "string": str,
    "integer": int,
    "number": (int, float),
    "boolean": bool,
    "null": type(None),
}
SHA256 = re.compile(r"^[0-9a-f]{64}$")


class CorpusError(Exception):
    """A malformed record, schema or packet."""


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_jsonl(path):
    records = []
    with Path(path).open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as error:
                raise CorpusError(f"{path}:{number}: invalid JSON: {error}") from error
    return records


def write_jsonl(path, records):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, sort_keys=True) + "\n")


def load_schema(schema_dir, name):
    path = Path(schema_dir) / name
    try:
        schema = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise CorpusError(f"cannot read schema {path}: {error}") from error
    check_schema_keywords(schema, "$")
    return schema


def check_schema_keywords(schema, where):
    """Refuse schema features the stdlib validator does not implement."""
    if isinstance(schema, list):
        for index, item in enumerate(schema):
            check_schema_keywords(item, f"{where}[{index}]")
        return
    if not isinstance(schema, dict):
        return
    unsupported = set(schema) - SUPPORTED_SCHEMA_KEYWORDS
    if unsupported:
        raise CorpusError(
            f"{where}: unsupported schema keyword(s): {sorted(unsupported)}"
        )
    for key in ("properties",):
        for name, sub in schema.get(key, {}).items():
            check_schema_keywords(sub, f"{where}.{key}.{name}")
    if isinstance(schema.get("items"), dict):
        check_schema_keywords(schema["items"], f"{where}.items")


def type_matches(value, name):
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if name == "boolean":
        return isinstance(value, bool)
    if name not in JSON_TYPES:
        raise CorpusError(f"unsupported JSON type in schema: {name}")
    return isinstance(value, JSON_TYPES[name])


def validate_instance(value, schema, where):
    """Validate against the JSON Schema subset documented above."""
    errors = []
    expected = schema.get("type")
    if expected is not None:
        names = expected if isinstance(expected, list) else [expected]
        if not any(type_matches(value, name) for name in names):
            return [
                f"{where}: expected type {'/'.join(names)}, got {type(value).__name__}"
            ]
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{where}: value {value!r} is not one of {schema['enum']}")
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            errors.append(f"{where}: shorter than {schema['minLength']} characters")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append(f"{where}: {value!r} does not match {schema['pattern']}")
        if schema.get("format") == "date":
            try:
                parsed = datetime.date.fromisoformat(value)
            except ValueError:
                errors.append(f"{where}: {value!r} is not an ISO date")
            else:
                if parsed.isoformat() != value:
                    errors.append(f"{where}: {value!r} is not a canonical ISO date")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            errors.append(f"{where}: fewer than {schema['minItems']} items")
        if isinstance(schema.get("items"), dict):
            for index, item in enumerate(value):
                errors.extend(
                    validate_instance(item, schema["items"], f"{where}[{index}]")
                )
    if isinstance(value, dict):
        for name in schema.get("required", []):
            if name not in value:
                errors.append(f"{where}: missing required field {name!r}")
        properties = schema.get("properties", {})
        for name, sub in value.items():
            if name in properties:
                errors.extend(
                    validate_instance(sub, properties[name], f"{where}.{name}")
                )
            elif schema.get("additionalProperties") is False:
                errors.append(f"{where}: unknown field {name!r}")
    return errors


def safe_rel(path):
    candidate = Path(path)
    parts = candidate.parts
    if (
        not parts
        or candidate.is_absolute()
        or any(part in ("..", "") for part in parts)
    ):
        raise CorpusError(f"unsafe relative path {path!r}")
    return candidate


def load_cases(paths, schema_dir=DEFAULT_SCHEMA_DIR):
    schema = load_schema(schema_dir, CASE_SCHEMA_FILE)
    records, errors, seen = [], [], set()
    for path in paths:
        for index, record in enumerate(read_jsonl(path), 1):
            where = f"{path}:{index}"
            errors.extend(validate_instance(record, schema, where))
            if not isinstance(record, dict):
                continue
            case_id = record.get("id")
            if case_id in seen:
                errors.append(f"{where}: duplicate case id {case_id!r}")
            seen.add(case_id)
            if isinstance(case_id, str) and (
                ".." in case_id or "//" in case_id or case_id.startswith("/")
            ):
                errors.append(f"{where}: unsafe case id {case_id!r}")
            for entry in record.get("files", []):
                if not isinstance(entry, dict):
                    continue
                try:
                    safe_rel(entry.get("path", ""))
                except CorpusError as error:
                    errors.append(f"{where}: {error}")
                digest = entry.get("sha256")
                if isinstance(digest, str) and not SHA256.match(digest):
                    errors.append(f"{where}: {digest!r} is not a lowercase SHA-256")
            records.append(record)
    if errors:
        raise CorpusError("\n".join(errors))
    return records


def load_reviews(paths, case_ids, schema_dir=DEFAULT_SCHEMA_DIR):
    schema = load_schema(schema_dir, REVIEW_SCHEMA_FILE)
    records, errors, seen = [], [], set()
    for path in paths:
        for index, record in enumerate(read_jsonl(path), 1):
            where = f"{path}:{index}"
            errors.extend(validate_instance(record, schema, where))
            if not isinstance(record, dict):
                continue
            case_id = record.get("id")
            if case_id not in case_ids:
                errors.append(f"{where}: unknown case id {case_id!r}")
            key = (case_id, record.get("reviewer"))
            if key in seen:
                errors.append(
                    f"{where}: duplicate review for case {case_id!r} by {key[1]!r}"
                )
            seen.add(key)
            records.append(record)
    if errors:
        raise CorpusError("\n".join(errors))
    return records


def packet_path(case_id, source_path):
    """Keep the case id as the packet directory, without duplicating it in the path."""
    id_parts = safe_rel(case_id).parts
    source_parts = safe_rel(source_path).parts
    if source_parts[: len(id_parts)] == id_parts:
        source_parts = source_parts[len(id_parts) :]
    if not source_parts:
        raise CorpusError(
            f"case {case_id!r}: file path {source_path!r} has no file name"
        )
    return Path(*id_parts, *source_parts)


def export_packet(cases, source_root, out_dir, reviewer=None):
    out_dir = Path(out_dir)
    source_root = Path(source_root)
    if out_dir.exists() and any(out_dir.iterdir()):
        raise CorpusError(
            f"output directory {out_dir} is not empty; refusing to mix packets"
        )
    packet, template, manifest_files = [], [], []
    for case in cases:
        files = []
        for entry in case["files"]:
            source = source_root / safe_rel(entry["path"])
            if not source.is_file():
                raise CorpusError(f"case {case['id']!r}: missing source file {source}")
            data = source.read_bytes()
            digest = sha256(data)
            if digest != entry["sha256"]:
                raise CorpusError(
                    f"case {case['id']!r}: {entry['path']} has sha256 {digest}, record says {entry['sha256']}"
                )
            target = out_dir / "files" / packet_path(case["id"], entry["path"])
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            relative = target.relative_to(out_dir).as_posix()
            files.append(
                {
                    "path": entry["path"],
                    "packet_path": relative,
                    "sha256": digest,
                    "bytes": len(data),
                }
            )
            manifest_files.append(
                {"case": case["id"], "path": entry["path"], "sha256": digest}
            )
        packet.append(
            {
                "id": case["id"],
                "source_repo": case["source_repo"],
                "source_commit": case["source_commit"],
                "license": case["license"],
                "detector": case["detector"],
                "files": files,
            }
        )
        template.append(
            {
                "id": case["id"],
                "reviewer": reviewer or "",
                "decision": "",
                "rationale": "",
                "date": "",
            }
        )
    # Blind by construction: the packet is built from an allow-list of fields.
    forbidden = {
        "label",
        "rationale",
        "expected_output",
        "reviewer",
        "date",
        "family",
        "notes",
    }
    for record in packet:
        leaked = forbidden & set(record)
        if leaked:  # pragma: no cover - guard against a future field addition
            raise CorpusError(
                f"case {record['id']!r}: packet would leak {sorted(leaked)}"
            )
    write_jsonl(out_dir / "packet.jsonl", packet)
    write_jsonl(out_dir / "review-template.jsonl", template)
    manifest = {
        "version": "corpus-review-packet-v1",
        "cases": len(packet),
        "files": manifest_files,
    }
    (out_dir / "packet-manifest.json").write_text(
        json.dumps(manifest, indent=1, sort_keys=True) + "\n"
    )
    return packet, template


def cohen_kappa(pairs):
    """Cohen's kappa for (reviewer A, reviewer B) binary labels."""
    n = len(pairs)
    if n == 0:
        return None
    both_positive = sum(1 for a, b in pairs if a == "positive" and b == "positive")
    both_negative = sum(1 for a, b in pairs if a == "negative" and b == "negative")
    a_positive_b_negative = sum(
        1 for a, b in pairs if a == "positive" and b == "negative"
    )
    a_negative_b_positive = sum(
        1 for a, b in pairs if a == "negative" and b == "positive"
    )
    observed = (both_positive + both_negative) / n
    expected = (
        (both_positive + a_positive_b_negative)
        * (both_positive + a_negative_b_positive)
        + (both_negative + a_negative_b_positive)
        * (both_negative + a_positive_b_negative)
    ) / (n * n)
    kappa = None if expected == 1 else round((observed - expected) / (1 - expected), 6)
    return {
        "cases": n,
        "both_positive": both_positive,
        "both_negative": both_negative,
        "a_positive_b_negative": a_positive_b_negative,
        "a_negative_b_positive": a_negative_b_positive,
        "observed_agreement": round(observed, 6),
        "expected_agreement": round(expected, 6),
        "kappa": kappa,
    }


def kappa_by_detector(cases, reviews, reviewer_a, reviewer_b):
    detector_of = {case["id"]: case["detector"] for case in cases}
    by_case = {}
    for review in reviews:
        if review["reviewer"] not in (reviewer_a, reviewer_b):
            continue
        if review["id"] not in detector_of:
            raise CorpusError(f"review for unknown case {review['id']!r}")
        by_case.setdefault(review["id"], {})[review["reviewer"]] = review["decision"]
    detectors = sorted(set(detector_of.values()))
    output = {"reviewer_a": reviewer_a, "reviewer_b": reviewer_b, "by_detector": {}}
    for detector in detectors:
        ids = [case_id for case_id, name in detector_of.items() if name == detector]
        pairs, excluded = [], {}
        for case_id in ids:
            decisions = by_case.get(case_id, {})
            a, b = decisions.get(reviewer_a), decisions.get(reviewer_b)
            if a in BINARY_DECISIONS and b in BINARY_DECISIONS:
                pairs.append((a, b))
            else:
                for decision in (a, b):
                    if decision is not None and decision not in BINARY_DECISIONS:
                        excluded[decision] = excluded.get(decision, 0) + 1
        entry = cohen_kappa(pairs) or {"cases": 0}
        entry["cases_in_detector"] = len(ids)
        entry["excluded_decisions"] = dict(sorted(excluded.items()))
        output["by_detector"][detector] = entry
    return output


def cmd_validate(args):
    cases = load_cases(args.cases, args.schema_dir)
    reviews = []
    if args.reviews:
        reviews = load_reviews(
            args.reviews, {case["id"] for case in cases}, args.schema_dir
        )
    print(f"ok: {len(cases)} case record(s), {len(reviews)} review record(s)")


def cmd_export(args):
    cases = load_cases(args.cases, args.schema_dir)
    packet, template = export_packet(cases, args.source_root, args.out, args.reviewer)
    print(
        f"wrote {len(packet)} case(s) and {len(template)} review template(s) to {args.out}"
    )


def cmd_import(args):
    cases = load_cases(args.cases, args.schema_dir)
    reviews = load_reviews(args.review, {case["id"] for case in cases}, args.schema_dir)
    reviews.sort(key=lambda record: (record["id"], record["reviewer"]))
    write_jsonl(args.out, reviews)
    print(f"wrote {len(reviews)} review record(s) to {args.out}")


def cmd_kappa(args):
    cases = load_cases(args.cases, args.schema_dir)
    reviews = load_reviews(
        [args.labels], {case["id"] for case in cases}, args.schema_dir
    )
    result = kappa_by_detector(cases, reviews, args.reviewer_a, args.reviewer_b)
    text = json.dumps(result, indent=1, sort_keys=True)
    if args.out:
        Path(args.out).write_text(text + "\n")
    print(text)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--schema-dir", default=str(DEFAULT_SCHEMA_DIR))
    sub = parser.add_subparsers(dest="command", required=True)

    validate = sub.add_parser("validate", help="validate case and review records")
    validate.add_argument("--cases", nargs="+", required=True)
    validate.add_argument("--reviews", nargs="*")
    validate.set_defaults(func=cmd_validate)

    export = sub.add_parser("export", help="write a blind review packet")
    export.add_argument("--cases", nargs="+", required=True)
    export.add_argument("--source-root", required=True)
    export.add_argument("--out", required=True)
    export.add_argument("--reviewer", default=None)
    export.set_defaults(func=cmd_export)

    imp = sub.add_parser("import", help="validate reviews and merge them")
    imp.add_argument("--cases", nargs="+", required=True)
    imp.add_argument("--review", nargs="+", required=True)
    imp.add_argument("--out", required=True)
    imp.set_defaults(func=cmd_import)

    kappa = sub.add_parser("kappa", help="Cohen's kappa per detector for two reviewers")
    kappa.add_argument("--cases", nargs="+", required=True)
    kappa.add_argument("--labels", required=True)
    kappa.add_argument("--reviewer-a", required=True)
    kappa.add_argument("--reviewer-b", required=True)
    kappa.add_argument("--out", default=None)
    kappa.set_defaults(func=cmd_kappa)

    args = parser.parse_args(argv)
    try:
        args.func(args)
    except CorpusError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
