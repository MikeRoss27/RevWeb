# Frozen held-out split (v1)

Frozen on 2026-12-09 by [`freeze.py`](freeze.py). The machine-readable split is
[`manifest.json`](manifest.json); regenerate or re-check it with:

```sh
python3 benchmarks/external-corpus/v2/holdout/freeze.py --check
```

## Rule

Families, not snippets:

1. A family is reserved when
   `sha256("webrev-holdout-v1:" + family) % 3 == 0`.
2. If a detector has no reserved family, the family with the smallest digest
   among that detector's families is reserved instead, so every detector keeps
   at least one held-out family.

The rule reads only family names, never labels or detector results. Family
names come from the pinned manifests: a GHSA repository, an npm package, a
sak3y task category (the dataset has no project id), an SDC defect family, a
multi-file source/sink template, or a whole single-project source. The
`family_basis` object in the manifest records this per source.

Application of the fallback in this freeze: `wpt-fetch-v1:fetch-api`, for the
two endpoint extractors.

## What is reserved

| Workspace | Cases in pool | Cases reserved |
| --- | ---: | ---: |
| `benchmarks/external-corpus/v1` | 331 | 133 |
| `benchmarks/external-endpoints/wpt-fetch-v1` | 18 | 18 |
| `benchmarks/external-secrets/sdc-v1` | 8 | 3 |
| `benchmarks/external-domxss/multifile-v1` | 342 | 123 |
| `benchmarks/external-domxss/multifile-negatives-v1` | 20 | 20 |
| `benchmarks/external-candidates/swipe-v1` | 30 | 0 |

These counts are an inventory of the split, not a pooled benchmark result.
Across the reserved cases: `dom_xss_flow` 276 cases, `js_ast_endpoint` 18,
`js_regex_endpoint` 18, `secrets` 3 (a WPT case is listed under both endpoint
extractors). Reserved labels are positive 203, negative 78, background 11 and
fixed 5; whole families are reserved, so non-binary labels stay in the manifest
but never enter binary metrics.

## Manifest entry

Each case records `id`, `workspace`, `source`, `family`, `label`, `detectors`,
`files` (`path` and `sha256`) and `case_sha256`. The case digest is the SHA-256
of the canonical JSON

```json
{"id": "...", "files": [{"path": "...", "sha256": "..."}]}
```

with files sorted by path and `sort_keys=True, separators=(",", ":")`. For cases
whose files are embedded as text in a `cases.jsonl`, the file hash is over the
UTF-8 bytes of the embedded string. Paths are relative to the named workspace,
except `external-corpus/v1`, whose manifest paths are cache-relative and are
verified by `python3 scripts/external_corpus.py verify`.

## Use

- **Unread during tuning.** No file of a reserved case may be read, run,
  summarised or grepped while changing a detector. Tuning uses the development
  side only.
- **One shot.** Score each detector revision once, publish every per-source
  result including failures, then do not tune and re-score the same split. A
  changed detector needs a new frozen split version; the old result stays
  published for the old revision.
- **No re-labelling.** The blind review kit must not be pointed at these
  cases. Their labels stay as recorded here.
- **No silent edits.** Re-freezing overwrites the manifest only with a new
  version and a written reason.

## Limits

- **Prior exposure.** Every case here already ran through the detector and has
  published aggregate results. This freeze protects future tuning only; it is
  not a pristine holdout and cannot undo what was already read.
- **`sak3y` families are task categories**, not project families, because the
  dataset carries no project identity. Snippets in one category are related but
  not from one project.
- **Single-project sources** (`pwnfunction`, `domdig`, WPT, SWIPE) are either
  wholly reserved or wholly absent. A source split at file level would put one
  project on both sides.
- The split does not add cases: it only reserves existing ones. Coverage is
  therefore bounded by the coverage matrix.
