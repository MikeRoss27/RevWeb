# Coverage matrix (v2)

Status: inventory of the labelled assets that exist in this repository on
2026-12-09, before any independent review. It is the factual basis for the
"documented scope" interpretation in `README.md`: coverage of the declared
source classes, not of web applications in general.

Counts are cases, not findings or files. `single` / `multi` are files per
case. `n/a` marks an excerpt-level probe or an active lab that has no
file-level cases. `fixed` is a post-fix file, not a negative; `background` is
unlabelled code, not a claim of safety; `ambiguous` and `inconclusive` are
excluded from binary metrics. No row is pooled with another.

## Detectors covered

| Detector | Source classes with cases | Binary negatives exist? | Multi-file cases? | Independent label review? |
| --- | --- | --- | --- | --- |
| `dom_xss_flow` | advisory CVE, ML dataset, XSS game, scanner pages, npm libraries, academic dataset, maintainer fixtures, SWIPE artifact, application probe | yes (sak3y, maintainer negatives, SWIPE) | yes | no |
| `js_ast_endpoint` | upstream test suite, maintainer fixtures, application probe | yes (WPT, maintainer) | no | no |
| `js_regex_endpoint` | upstream test suite, maintainer fixtures, application probe | yes (WPT, maintainer) | no | no |
| `http_parameters` | maintainer fixtures, application probe | yes (maintainer only) | no | no |
| `secrets` | security defect corpus, maintainer fixtures | yes (SDC, maintainer) | no | no |
| `open_redirect` | local DAST lab | yes (one secure route) | n/a | no |
| `ssrf` | none | no | no | no |

## DOM XSS flow (`dom_xss_flow`)

| Source | Source type | Labels | Single-file | Multi-file |
| --- | --- | --- | ---: | ---: |
| `benchmarks/external-corpus/v1/` `ghsa` | Advisory CVE project, 13 repositories | positive 15, fixed 15 | 20 (positive 10, fixed 10) | 10 (positive 5, fixed 5) |
| `benchmarks/external-corpus/v1/` `sak3y` | ML-labelled dataset, 18 task families | positive 124, negative 126 | 250 | 0 |
| `benchmarks/external-corpus/v1/` `pwnfunction` | XSS game | positive 14 | 14 | 0 |
| `benchmarks/external-corpus/v1/` `domdig` | Scanner test pages | positive 8, ambiguous 1 | 0 | 9 |
| `benchmarks/external-corpus/v1/` `npm` | npm library distributions | background 28 | 28 | 0 |
| `benchmarks/external-domxss/multifile-v1/` | Academic multi-file dataset, 69 templates × 5 splitting methods | positive 342 | 0 | 342 (3-4 files) |
| `benchmarks/external-domxss/multifile-negatives-v1/` | Maintainer-authored negative shapes | negative 20 | 0 | 20 (3-4 files) |
| `benchmarks/external-candidates/swipe-v1/` | SWIPE scanner artifact | positive 16, negative 13, inconclusive 1 | 28 | 2 |
| `benchmarks/static-corpus/v1/` | Maintainer-authored fixtures, dev/validation by family | positive 4, negative 4, ambiguous 2 | 10 | 0 |
| `benchmarks/juice-shop/v19.0.0/` | OWASP Juice Shop probe | positive 1 | n/a (excerpt) | n/a (excerpt) |

## Endpoint extraction (`js_ast_endpoint`, `js_regex_endpoint`)

Both extractors are run independently on the same inputs.

| Source | Source type | Labels | Single-file | Multi-file |
| --- | --- | --- | ---: | ---: |
| `benchmarks/external-endpoints/wpt-fetch-v1/` | Upstream Web Platform Tests, one project and revision | positive 5, negative 5 | 10 | 0 |
| `benchmarks/external-endpoints/wpt-fetch-v1/holdout/` | Same upstream project, reserved sample | positive 4, negative 4 | 8 | 0 |
| `benchmarks/static-corpus/v1/` | Maintainer-authored fixtures | positive 4, negative 4, ambiguous 2 per extractor | 20 | 0 |
| `benchmarks/juice-shop/v19.0.0/` | OWASP Juice Shop probe | positive 1 per extractor | n/a (excerpt) | n/a (excerpt) |

## HTTP parameters (`http_parameters`)

| Source | Source type | Labels | Single-file | Multi-file |
| --- | --- | --- | ---: | ---: |
| `benchmarks/static-corpus/v1/` | Maintainer-authored fixtures | positive 4, negative 4, ambiguous 2 | 10 | 0 |
| `benchmarks/juice-shop/v19.0.0/` | OWASP Juice Shop probe | positive 1 | n/a (excerpt) | n/a (excerpt) |

## Secrets (`secrets`)

| Source | Source type | Labels | Single-file | Multi-file |
| --- | --- | --- | ---: | ---: |
| `benchmarks/external-secrets/sdc-v1/` | Security Defect Corpus, three correlated families | positive 5, negative 3 | 8 | 0 |
| `benchmarks/static-corpus/v1/` | Maintainer-authored fixtures | positive 4, negative 4, ambiguous 2 | 10 | 0 |

## Open redirect (`open_redirect`)

| Source | Source type | Labels | File-level? |
| --- | --- | --- | --- |
| `benchmarks/vulnerableapp/2026-10-16/open-redirect/` | OWASP VulnerableApp, pinned local lab | 9 vulnerable routes, 2 secure routes, 1 manual control | n/a (active DAST) |

Measured on the revised probe: TP 8, FN 1, FP 0, TN 1, one secure route
refused. The 159 out-of-slice comparator rows are not true negatives.

## SSRF (`ssrf`)

No labelled external case exists. The detector is covered by local unit and
integration fixtures only, which are not a corpus and are not counted here.

## Gaps

- **No sampling frame.** Sources were found by search and audit, not drawn
  from a defined population of web code or applications. Nothing in this
  matrix estimates how common each source class is, so "representative" can
  only mean "covers the classes we declared".
- **No independent label review yet.** Every label is either an upstream
  author's, a single dataset labeller's, or a Webrev maintainer's. No reviewer
  outside the implementation team has adjudicated a label, and no agreement
  statistic (kappa) exists. `sak3y` has one labeller; the GHSA labels are
  advisory-text proxies for changed files; the WPT annotations, the SDC
  remapping and the multi-file negatives are maintainer work.
- **DOM XSS negatives are thin.** The only large negative set is `sak3y`
  (single labeller, generated function snippets, no project identity). The
  multi-file negatives are maintainer-authored. `fixed` and `background`
  cases are not negatives.
- **Multi-file coverage is positive-only upstream.** `multifile-v1` is 69
  correlated templates expanded five ways and has no negatives. `domdig` is
  two-file at most. No independently labelled multi-file negative set exists
  here.
- **Endpoints rest on one upstream project.** WPT Fetch is the only external
  endpoint source, and it has no multi-file cases. There is no external
  negative sample from another project.
- **HTTP parameters have no external labelled set.** Juice Shop is a
  positive-only excerpt probe.
- **Secrets rest on eight files in three correlated families**, with
  maintainer-remapped labels and no browser-side negatives.
- **Active detectors are outside this matrix.** SSRF has no external corpus;
  open redirect has one small lab. Their results cannot be pooled with static
  extraction.
- **Licence diversity is uneven.** Some sources are fetched only (GPL-3.0
  domdig, no-declared-licence sak3y) and no third-party code is committed.
- **No probability sample, no recall estimate for real applications.** The
  matrix documents which classes are exercised; it does not establish that the
  corpus resembles the web.
