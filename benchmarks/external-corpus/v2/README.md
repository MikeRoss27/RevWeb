# External corpus protocol (v2): documented scope and blind review

Status: **protocol frozen on 2026-12-09. No independent review has been
performed and no held-out scoring has been run.** The Step 5 acceptance item
"external representative corpus with positives and negatives, labels examined
independently" in `goal.md` stays unchecked. This workspace defines how such a
claim would be produced and honestly bounded; it does not make it.

This file is the pre-registered protocol. Changing it after a review or a
scoring run requires a new version, not an edit here.

## Why v2

`benchmarks/external-corpus/v1/` measured 331 cases across five sources, but
its labels are upstream third-party labels or one-time maintainer tagging, and
no reviewer independent of this repository examined them; v1's own README
documents that limit. There is also no sampling frame: sources were found by
search and audit, not drawn from a population. v2 adds the missing protocol and
the coverage inventory; it does not re-run the detector or copy third-party
code.

## Scope interpretation (owner decision, 2026-12-09)

The acceptance item says "représentatif". This protocol interprets that as
**representative of the declared source classes**: for each detector, the
corpus covers the kinds of sources that were deliberately declared, and the
coverage matrix (`coverage-matrix.md`) records which class × label ×
single/multi-file cells actually exist.

Declared source classes in the current pool:

- advisory / CVE project code (GHSA DOM XSS advisories with their fix commits)
- an ML-labelled XSS dataset (`sak3y/ML-XSS-Detector`)
- XSS game challenges (`pwnfunction`)
- scanner test pages (`domdig`)
- npm library distribution files (background only, unlabelled)
- upstream Web Platform Tests (Fetch API)
- a security defect corpus (Russ Davies, Security Defect Corpus)
- an academic multi-file DOM XSS dataset (Kanaoka laboratory, derived from
  Firing Range)
- a scanner research artifact (SWIPE)
- maintainer-authored fixtures (`benchmarks/static-corpus/v1/`,
  `multifile-negatives-v1`)
- one application probe (OWASP Juice Shop) and one local DAST lab
  (OWASP VulnerableApp open redirect)

What this interpretation **does** claim: the corpus exercises each declared
class for the detectors listed in the matrix, with cases traceable to a pinned
source and hash.

What it **does not** claim: that the classes are a probability sample of web
code or applications, that their proportions reflect reality, or that precision
and recall generalize beyond them. No sampling frame exists, so no such claim
is made. `coverage-matrix.md` lists the gaps, including the thin negative sets
and the absence of an external HTTP-parameter or SSRF corpus.

## Case record

One JSON object per line, validated against
[`schema/case-record.schema.json`](schema/case-record.schema.json):

| Field | Meaning |
| --- | --- |
| `id` | Stable unique id, slash-separated, no whitespace or `..` |
| `source_repo` | Upstream repository or dataset name |
| `source_commit` | Exact pinned revision: 40-hex git commit, or the recorded version/revision for non-git sources |
| `files` | Every file needed to evaluate the case, each `{path, sha256}` |
| `license` | Upstream licence, or `none declared` |
| `detector` | Detector under test (`dom_xss_flow`, `js_ast_endpoint`, `js_regex_endpoint`, `http_parameters`, `secrets`, `open_redirect`, `ssrf`) |
| `expected_output` | Expected behaviour in words, never a predicted finding |
| `label` | `positive`, `negative`, `ambiguous`, `fixed`, `background` or `inconclusive` |
| `rationale` | Why the label follows from the source alone |
| `reviewer` | Who produced the label, or `pending` |
| `date` | ISO date the label was recorded |

Optional fields are `family` (split unit), `source_class` (coverage matrix
class) and `notes`. Unknown fields are rejected, so detector output cannot be
smuggled into a record.

A case is the unit of evaluation: one file, or one multi-file project when the
detector under test has a declared multi-file mode. The record says which files
belong to it.

## Blind review procedure

The review pool is every case outside the held-out split whose label was not
produced by an independent review: all of `external-corpus/v1`, the WPT
annotations, the SDC remapping, the multi-file negatives, the SWIPE
adjudication, the maintainer fixtures and the Juice Shop probe. The pool is
recorded as a list of case ids before export. Converting an existing source
manifest into v2 case records is a maintainer step; it copies no source into
this repository.

1. **Export.** `scripts/corpus_review.py export` builds a packet from case
   records. It copies and hash-checks the source files and writes only `id`,
   `source_repo`, `source_commit`, `license`, `detector` and file hashes. It
   never writes `label`, `rationale`, `expected_output`, a previous reviewer or
   any detector finding. `packet-manifest.json` records the hashes.
2. **Reviewers.** At least two named human reviewers per detector, not
   implementers of that detector, with no access to detector output or to each
   other's decisions before submission. A second automated agent does not count
   as independent.
3. **Materials.** Each reviewer gets the packet, the source files and
   [`labelling-guide.md`](labelling-guide.md). They do not search for the
   upstream advisory, dataset row or fix commit.
4. **Records.** Each reviewer fills `review-template.jsonl`, one record per
   case, validated against
   [`schema/review-record.schema.json`](schema/review-record.schema.json):
   `{id, reviewer, decision, rationale, date}` with decision in
   `positive`, `negative`, `ambiguous`, `untested`, `refused`, `errored`.
5. **Import.** `scripts/corpus_review.py import` rejects unknown case ids,
   duplicate `(case, reviewer)` records, malformed dates and any field outside
   the review schema.
6. **Agreement.** `scripts/corpus_review.py kappa` computes Cohen's kappa per
   detector between two reviewers on their binary decisions, with
   `kappa = (observed - expected) / (1 - expected)` on the 2×2 table; when
   expected agreement is 1, kappa is undefined and only observed agreement is
   reported. Observed and expected agreement, the 2×2 counts and every
   excluded decision are reported. No threshold is used to declare a detector
   validated; kappa is reported, not rounded up.
7. **Adjudication.** Every disagreement goes to a third reviewer who is
   neither of the two nor an implementer. They see the source, both decisions
   and both rationales, never detector output, and choose the final label with
   a written reason. Ties are not averaged.

No label is changed after the detector has run on it. If a label is wrong, the
case is excluded with a reason and a new record is added; the old one stays in
the history.

## Exclusion rules

- `fixed`, `background`, `ambiguous` and `inconclusive` case labels are
  excluded from binary metrics. `fixed` is a post-fix file, not a negative;
  `background` is unlabelled code, not a claim of safety.
- `untested`, `refused` and `errored` review decisions are reported separately
  with their reason and never count as true negatives.
- A case whose detector could not run is a coverage gap, not a pass.
- No case is dropped silently: every case is in a metric, in an exclusion
  list, or in a reported failure list.

## Held-out split

The split is frozen in
[`holdout/manifest.json`](holdout/manifest.json), generated by
[`holdout/freeze.py`](holdout/freeze.py) (re-check with `--check`). It selects
**families**, never individual snippets:

1. a family is reserved when
   `sha256("webrev-holdout-v1:" + family) % 3 == 0`;
2. if a detector has no reserved family, the family with the smallest digest
   for that detector is reserved instead, so every detector keeps at least one
   held-out family.

Families are GHSA repositories, npm packages, sak3y task categories (the
dataset has no project id), SDC defect families, multi-file source/sink
templates, or whole single-project sources. Every reserved case keeps its
existing label; nothing is re-labelled.

**Prior exposure is a real limit.** All of these cases already ran through the
detector, and their aggregate results are published. The split is a freeze from
2026-12-09 onward: it must stay unread during tuning, and any future change
must not be tuned against it. It cannot undo what was already seen, so it is
weaker than a pristine holdout and is not presented as one. `sak3y` families
are task categories, not projects, which is a second documented weakness.

The held-out cases are not part of the blind review above: the review must not
re-label them. They are scored once under the rule below.

## One-shot scoring rule

For each detector revision:

1. Freeze the detector commit, configuration, budgets, corpus manifest and
   adjudicated labels before running.
2. Run the held-out split once and publish every per-source result, including
   failures, exclusions and coverage gaps.
3. Do not tune on those results and re-score the same split. A detector changed
   after seeing them needs a new frozen split version; the old result stays
   published as the record for the old revision.
4. Re-scoring is allowed only for a harness defect, with the reason and both
   results recorded.

## Metrics and no pooling

Binary metrics are TP, FP, FN and TN per detector and per source, with
precision, recall, FPR and FNR and Wilson 95% intervals. A case with an
excluded label or decision is never a TN. Results from different sources are
never pooled: there is no single accuracy number. Kappa is an agreement
statistic per detector, not an accuracy measure, and is not pooled with
detection rates.

## Reproducing

```sh
python3 scripts/corpus_review.py validate \
  --cases benchmarks/external-corpus/v2/fixtures/cases.jsonl \
  --reviews benchmarks/external-corpus/v2/fixtures/review-a.jsonl \
            benchmarks/external-corpus/v2/fixtures/review-b.jsonl
python3 -m unittest discover -s scripts -p 'test_*.py' -v
python3 benchmarks/external-corpus/v2/holdout/freeze.py --check
```

## What this does not establish

- Independent human review: not done. The kit only makes it possible.
- Kappa: no value exists yet.
- Representativeness of web applications: not claimed and not measurable
  without a sampling frame.
- Precision or recall: no detector was run for this protocol, and the held-out
  split has not been scored.
- SSRF, HTTP-parameter and general URL-navigation coverage: absent or probe-only
  externally, as the coverage matrix records.

The Step 5 corpus acceptance item remains open until independent humans review
the labels (with reported agreement) and the remaining representativeness
limits are honestly accepted or closed.
