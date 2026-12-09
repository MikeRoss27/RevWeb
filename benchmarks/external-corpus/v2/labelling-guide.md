# Labelling guide (v2)

You are reviewing cases for one detector at a time. Decide from the source files
and this guide only. Do not run Webrev, do not read its reports, and do not look
up the upstream advisory, dataset label, fix commit or issue. If you already
know a case's upstream label, say so in your rationale and mark it `ambiguous`
instead of pretending to be blind.

Record one decision per case:

- `positive`: the source shows the behaviour the detector is meant to report.
- `negative`: the source shows no such behaviour.
- `ambiguous`: the decision depends on information the case does not contain,
  on runtime behaviour, or on a judgement this guide does not settle.
- `untested`: you could not inspect the case (missing file, unreadable input).
- `refused`: you declined to review it (licence, safety, conflict of interest).
- `errored`: the packet or tooling failed.

Only `positive` and `negative` enter kappa and binary metrics. The others are
reported separately.

## Independence rules

- Review alone. Do not discuss a case with the other reviewer before both
  review files are submitted.
- Do not search for the project, the CVE, the dataset row or the fix diff.
- Do not use an AI assistant to produce the decision. A second automated agent
  is not an independent reviewer.
- Do not redistribute the packet. Some sources are fetched under licences that
  do not allow it, and no third-party code is committed to this repository.
- State a conflict of interest (you wrote the detector or the case) and refuse.

## DOM XSS flow (`dom_xss_flow`)

### Source

A value an attacker can control from outside the application's trust boundary
and that enters the reviewed code. Examples:

- `location.href`, `location.hash`, `location.search`, `location.pathname`,
  `document.URL`, `document.documentURI`
- `document.referrer`, `document.cookie`, `window.name`
- `event.data` in a `message` handler, or a value received through
  `postMessage`
- a `URL` / `URLSearchParams` object, or a parsed query parameter, built from
  one of the values above
- an imported value that the case shows is derived from one of them

Not a source: a constant, a value read from server-rendered markup with no
evidence that it is attacker-controlled, `localStorage` content whose writer is
not shown, environment configuration, timestamps or random values. If the case
shows an attacker-controlled write to storage and a later read, treat the read
as a source and say so.

### Sink

An operation that interprets its argument as HTML, code or a navigable URL:

- HTML: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`,
  `document.writeln`, `iframe.srcdoc`, jQuery `html()` / `append()` with
  untrusted input
- code: `eval`, `Function`, `setTimeout` / `setInterval` with a string,
  script-element injection
- URL / script context: assignment to `location` or `location.href`, a
  `javascript:` URL, `setAttribute` of an `on*` handler
- framework equivalents when the source shows them (for example Angular
  `bypassSecurityTrustHtml` reaching an `[innerHTML]` binding)

Not a sink: `textContent`, `innerText`, `console.log`, `JSON.stringify`, a
plain variable assignment, a network request.

### Sanitizer

A transformation that removes the danger for that sink on that path:

- `DOMPurify.sanitize` (or an equivalent allow-list HTML sanitizer)
- HTML entity encoding that covers `<` and `>` before an HTML sink
- numeric or boolean coercion before an HTML sink
- a strict allow-list validation of the value
- framework auto-escaping, unless the case explicitly bypasses it

`textContent` is not a sanitizer: it is a different, safe sink. `encodeURIComponent`
is not an HTML sanitizer. A filter that blocks one payload but not the character
that enables injection is not a sanitizer. DOMPurify followed by a deliberate
bypass in the same path is still sanitized only if the bypass does not restore
the dangerous value.

### Decision

- `positive`: a concrete path from a source to a sink in the provided files,
  with no effective sanitizer on that path.
- `negative`: no such path; every sink receives a constant, a sanitized value,
  or a non-dangerous value; or the apparent source is not attacker-controlled.
- `ambiguous`: the path is cut by a file boundary the case does not provide, a
  third-party function's behaviour is unknown, the source's controllability is
  unclear, or the code is unreachable in a way that changes the answer.

Judge the dataflow in the code, not whether the page has an entry point that
calls it. If a function containing the flow is never called, still decide on the
flow and note the reachability in the rationale. Mark `ambiguous` when the code
is plainly dead (`if (false)`, constant-folded branch).

A multi-file case is one project: follow imports, exports and message handlers
across its files. A single-file case is one file: a flow that visibly continues
in an imported module the case does not include is `ambiguous`, not `negative`.

## Endpoint extraction (`js_ast_endpoint`, `js_regex_endpoint`)

### Endpoint

A network destination that the code actually requests or constructs for a
request: a URL literal (or a template with a resolvable prefix) passed to
`fetch`, `XMLHttpRequest.open`, `WebSocket`, `EventSource`,
`navigator.sendBeacon`, an HTTP client method, or an equivalent.

Not an endpoint: a `Response` constructed locally, a URL only parsed with
`new URL` and never requested, a string in a comment, a regex, a DOM id, or a
server-side route table when the case is client code.

### Decision

- `positive`: the case contains the annotated request fragment as part of a
  requested URL.
- `negative`: no network destination is requested, or only local `Response`
  objects are built.
- `ambiguous`: the URL is assembled from a value the file does not resolve, or
  the request call itself is unclear.

For a negative case, any endpoint finding is a false positive, so be strict
about what counts as a request.

## HTTP parameters (`http_parameters`)

### Parameter

A name/value pair that is actually sent in an HTTP request: a query key, a form
field, a request body key, or a path segment that the code inserts into a
request URL.

Not a parameter: a JavaScript variable, an object property used only locally, a
DOM id or class, a function argument that never reaches a request.

### Decision

- `positive`: the named key is part of a request the code constructs.
- `negative`: no request key is constructed, or the apparent key stays local.
- `ambiguous`: the request is conditional on a value the case does not show.

## Secrets (`secrets`)

This detector measures **static credential presence**, not exploitability.

### Credential

A literal value used for authentication or authorization: an API key, access
token, password, private key, session secret or similar. The value must be
present in the source text; reachability does not matter, because a retired
code path still ships the secret.

Not a credential: an environment-variable name, a placeholder explicitly
documented as fake, an HTML id or class, a CSS property, an ordinary JavaScript
variable or function name, an integrity hash, a public identifier, or a
non-secret configuration value.

### Decision

- `positive`: a credential-shaped literal is present, even if the surrounding
  function is unreachable.
- `negative`: the only apparent secrets are placeholders, environment
  references, or non-secret identifiers.
- `ambiguous`: the literal could be a test value or a real credential and the
  source does not say which.

## Open redirect (`open_redirect`)

- `positive`: a redirect target (3xx `Location`, or `location` assignment) can
  be an attacker-controlled external URL.
- `negative`: the target is fixed, or restricted to the same origin by a check
  the source shows.
- `ambiguous`: the validation is partial or depends on runtime configuration.

## Recording

For each case write:

```json
{"id": "case-id", "reviewer": "your-name", "decision": "positive", "rationale": "Exact evidence: file, symbol, source expression, sink expression, sanitizer or its absence.", "date": "2026-12-09"}
```

Name the evidence, not a verdict alone. "Looks vulnerable" is not a rationale.
If you mark `ambiguous`, say exactly what would settle it.

## Adjudication

A third reviewer, who is neither of the two original reviewers nor an
implementer of the detector, receives the source, both decisions and both
rationales, never detector output. They choose the final label and write the
reason. Ties are not averaged. If the third reviewer agrees with neither
original decision, they say so explicitly.

## Exclusion rules

- `fixed`, `background`, `ambiguous` and `inconclusive` case labels never enter
  binary metrics.
- `untested`, `refused` and `errored` review decisions never count as true
  negatives. They are listed with their reason.
- A detector that could not be run is not a passing detector.
- No case is dropped silently: every case is in a metric, in an exclusion
  list, or in a reported failure list.
