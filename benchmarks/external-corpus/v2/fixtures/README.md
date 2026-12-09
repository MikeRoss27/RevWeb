# Review-kit fixtures

Maintainer-authored inputs for `scripts/test_corpus_review.py`, under this
repository's MIT licence. No third-party code is included.

- `cases.jsonl`: seven case records across three detectors (four DOM XSS,
  two secrets, one two-file endpoint case), with the SHA-256 of every source.
- `sources/`: the tiny source files those records point to.
- `review-a.jsonl`, `review-b.jsonl`: two reviewers' decisions. For
  `dom_xss_flow` they produce a 2×2 table with observed agreement 0.75,
  expected agreement 0.5 and kappa 0.5. For `secrets`, kappa is 0.0; for
  `js_ast_endpoint`, expected agreement is 1 and kappa is undefined.

They test the tooling, not the detector: a perfect or imperfect kappa here says
nothing about Webrev's accuracy.
