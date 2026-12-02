# WPT Fetch endpoint corpus

The development sample contains ten unmodified JavaScript files from
[Web Platform Tests][wpt]. Five exercise server-facing Fetch behavior and
five construct Response inputs locally. The separate `holdout/` sample adds
four cases per label. Both samples use files from the same upstream revision
of `fetch/api`, retain the upstream [BSD-3-Clause license](LICENSE.md), and
pin their inputs and annotations in `SHA256SUMS`.

`cases.jsonl` maps each upstream test to the endpoint detector's task.
The WebRev annotations use the network behavior exercised by the upstream
test. The upstream authors wrote the tests independently of WebRev.
The WebRev case selection and annotations were performed here.

For each positive file, a detection requires an endpoint finding whose URL
contains the annotated request fragment. For each negative file, any
endpoint finding counts as a false positive. Both AST and regex extractors
are run independently. These are file-level metrics for one upstream suite.
The test inputs are parsed as text and never executed.

```sh
(cd benchmarks/external-endpoints/wpt-fetch-v1 && sha256sum -c SHA256SUMS)
(cd benchmarks/external-endpoints/wpt-fetch-v1/holdout && sha256sum -c SHA256SUMS)
cargo test --locked -p webrev-extract --test static_corpus wpt_fetch -- --nocapture
```

## Measured result

| Extractor | Run | TP | FP | FN | TN | Recall |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| JavaScript AST | Baseline | 0 | 0 | 5 | 5 | 0/5 |
| JavaScript AST | With relative concatenations | 2 | 0 | 3 | 5 | 2/5 |
| JavaScript AST | With local aliases | 3 | 0 | 2 | 5 | 3/5 |
| JavaScript regex | All runs | 2 | 0 | 3 | 5 | 2/5 |

Both extractors report the expected fragments in
`header-value-combining.any.js` and `http-response-code.any.js`. The local
alias change adds the AST template `../resources/cache.py?v={}` in
`conditional-get.any.js`, bringing combined coverage to 3/5. The remaining
cases start with an unresolved prefix. These results measure the cases
inspected to make the change.

`holdout/cases.jsonl` was annotated before scoring and its files were
excluded from development and tuning. The holdout shares the upstream
project and revision with the development sample.

| Extractor on holdout | TP | FP | FN | TN | Recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| JavaScript AST | 2 | 0 | 2 | 4 | 2/4 |
| JavaScript regex | 2 | 0 | 2 | 4 | 2/4 |

Both extractors report the two literal Fetch URLs. The missed cases obtain
a URL through a function parameter or import a prefix from the test harness.
This sample provides a separate score within WPT.

[wpt]: https://github.com/web-platform-tests/wpt/tree/09e87af41d570058ce2f7f5a97f30af9f101280e/fetch/api
