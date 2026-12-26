# Extractors & findings

Extraction is pure and synchronous: `webrev-extract` turns already-fetched
content into `Finding`s with no network or filesystem access. The
`ExtractorRegistry` runs every applicable extractor in priority order, and for
HTML inputs it cascades into inline `<script>` bodies so embedded JS is mined
too.

## Finding kinds

| Kind | Meaning | Typical `value` |
| --- | --- | --- |
| `endpoint` | Reachable API / network endpoint | `GET /api/users` |
| `parameter` | Parameter name the code reads or sends (query, JSON key, form field) — feeds param-mining candidates | `userId` |
| `route` | Client-side SPA router path | `/users/:id` |
| `graphql` | Named GraphQL operation | `query CurrentUser` |
| `secret` | Credential with plaintext and a deduplication fingerprint | `plaintext: AKIA…`, `value: fp:1a2b3c…` |
| `sourcemap` | `sourceMappingURL` reference | `app.js.map` |
| `technology` | Framework / BaaS / server fingerprint | `Supabase (baas/db)` |
| `form` | HTML form action + method | `POST /login` |
| `link` | Hyperlink worth noting | `/about` |
| `script` | Referenced script resource (incl. dynamic `import()` specifiers and bundler-manifest chunk paths) | `/static/app.js` |
| `config` | Embedded config constant, feature flag, or web-app-manifest setting | `featureFlag = true` |
| `header_name` | Request header name the code reads (`headers.get('X-…')`, `req.headers[…]`) — feeds header-mining candidates | `X-Internal-User-Id` |

Each finding carries a `Confidence` (`low` / `medium` / `high`) and a
`Provenance` (source + optional location).

## The extractor catalog

Listed by descending priority (higher runs first):

| Name | Priority | Applies to | Produces |
| --- | --- | --- | --- |
| `js-ast` | 90 | JS | Endpoints from `fetch`, `axios.*`, `XHR.open`, `new WebSocket/EventSource`, endpoint-shaped string literals, and dynamic `import("…")` specifiers (swc AST). |
| `html` | 80 | HTML | `<script src>`, `<a href>`, `<form>`. |
| `js-regex` | 70 | JS | Endpoint heuristics for minified/unparseable code (`fetch`, `axios`, `XHR`, `/api/*`, `ws(s)://`, absolute URLs). |
| `secret` | 65 | HTML + JS | Known credential shapes + Shannon-entropy tokens → fingerprints. |
| `sourcemap` | 60 | JS | `sourceMappingURL` references. |
| `tech` | 55 | HTML + JS | Technology/framework/BaaS/server fingerprints (body + URL + response headers). |
| `graphql` | 52 | HTML + JS | Named GraphQL operations, plus a flag when a shipped `IntrospectionQuery`/`__schema` signals the endpoint is worth probing manually. |
| `nextjs` | 51 | HTML + JS | Next.js page paths and build ID from embedded data and build manifests. |
| `nuxt` | 51 | JSON | Build ID and concrete prerendered paths from a Nuxt application manifest at `…/builds/meta/<id>.json`. |
| `routes` | 50 | HTML + JS | SPA routes (`path: "/…"`, `<Route path>`). |
| `params` | 48 | HTML + JS | Parameter names the code reads first (`URLSearchParams`/`searchParams.get\|has`, `location.search` parsing, `req.query`/`req.body` access + destructuring, `formData.get`), then query names, JSON keys, HTML form field names → `parameter` findings (Info), validated, deduped case-sensitively, capped 256/file. Feeds `--param-mining` candidates; see [wordlists.md](wordlists.md). |
| `config` | 47 | JS | Embedded config objects/constants whose key reads as a flag or setting (`featureFlag`, `DEBUG_MODE`, `apiVersion`, …) bound to a literal (swc AST). |
| `header-names` | 47 | HTML + JS | Request header names the code reads (`headers.get('X-…')`, `headers['X-…']`, `req.headers[…]`, `getHeader`/`setHeader`, `X-*` keys in `headers: {…}`) → `header_name` findings (Info), capped 256/file, known response headers filtered. Feeds `--header-mining` candidates; see [wordlists.md](wordlists.md). |
| `manifest` | 45 | JSON | W3C web app manifests (`start_url`/`scope`/`id`) and build-tool asset manifests (webpack `asset-manifest.json`, Vite `manifest.json`) — surfaces every emitted chunk path, including ones no page links to directly. |
| `buckets` | 44 | HTML + JS | Exposed cloud storage URLs — AWS S3 (virtual-host, path-style, regional), Google Cloud Storage, Azure Blob → endpoint findings. |
| `jwt` | 43 | HTML + JS | JWTs (base64url-decoded header/payload, flags `alg:none` and `alg:HS*`), `Bearer` tokens, and token-ish storage assignments → secret findings with plaintext. |
| `dom-sinks` | 42 | JS | Client-side XSS via lightweight intra-procedural taint: traces tainted sources (`location.*`, `document.cookie`, `window.name`, postMessage `event.data`, and `new URL(...)`/`new URLSearchParams(...)` parsed from any of those — so `new URL(location).searchParams.get(...)` stays tainted through later property access or method calls) into sinks (`innerHTML`, `eval`, `document.write`, `insertAdjacentHTML`, `new Function`, `dangerouslySetInnerHTML`, `location` nav), reporting `source -> sink` at high/medium confidence. Taint survives string concatenation (`+`) and the `||`/`??`/`&&` fallback idioms (`param || "default"`) on either operand; `DOMPurify.sanitize(...)` breaks it, as does a `.replace(pattern, entity)` chain of literal, single-character pattern/entity pairs once it covers both `<` → `&lt;` and `>` → `&gt;` (escaping only `&`/`"`/`'` does not break it, and a single unrelated `.replace()` call never does) — a multi-character regex class, a replacer function, or encoding via a helper other than a direct `.replace()` chain is not recognized and remains a known source of false positives (see `docs/benchmark-methodology.md`). Untraced sinks, `.wasm` references and origin-less postMessage receivers stay low-confidence leads. A top-level/exported function never called or referenced in its own file whose parameter reaches a sink is reported at low confidence as `function parameter (unverified caller) -> sink` (PR3 #76): the external caller is unknown, so the candidate is measured separately from verified flows and never pooled with them; nested functions, callbacks, object/class methods and module-private dead code in an ESM/CommonJS file are not candidates, and an in-file call (even with literals, even when also exported) disqualifies the function. Cross-file linking (explicit ES-module specifiers only) follows named/default imports, `ns.name` members of `import * as ns`, and `export {..} from` / `export * from` re-exports (`export *` skips `default`; a name from two different stars is ambiguous and dropped). A single file follows a tainted argument or return value through calls to its own top-level `function` declarations. `window.addEventListener('message', imported)` / `addEventListener('message', imported)` also crosses files when `imported` is a plain identifier imported (named or default, one hop — not through a re-export barrel) from another module's top-level `function` declaration: that declaration's first parameter is seeded as `event.data` and its body analyzed exactly as a same-file `message` handler (2026-10-19). Not tracked: classic non-module scripts across files, closures (arrow/function expressions, methods), computed namespace members (`ns[x]`) including a computed `addEventListener('message', table[key])` registration, a namespace-member handler (`addEventListener('message', ns.handler)`), a handler reached only through a re-export barrel, a handler bound to a `const`/arrow or function *expression* rather than a `function` declaration, `export * as ns from`, nested or block-level function declarations, and `onmessage = imported` (only the `addEventListener` registration form is linked across files so far); see `docs/benchmark-methodology.md`. |
| `csp` | 41 | HTML + headers | Passive Content-Security-Policy / security-header **policy** analysis (response headers + `<meta http-equiv>`): `unsafe-inline`/`unsafe-eval`/wildcards, missing `object-src`/`base-uri`, absent CSP, weak Referrer-/Permissions-Policy. Distinct from the active header check. |
| `ghost` | 40 | JS | "Ghost endpoints" — endpoints/targets inside a client-side access or feature gate (`if (user.isAdmin)`, `if (flags.beta)`, role checks); joins them to the surface plus a note naming the condition that hid them. |
| `wasm` | 39 | WASM | Recovers the host↔module boundary from a fetched `.wasm` binary: import/export section entries (low-confidence `config` findings) and endpoint-shaped strings found in data segments (low-confidence `endpoint` findings). No execution, disassembly or decompilation — section metadata and literal strings only. |

The AST extractor reports concatenations that start with a known relative
path as medium-confidence route templates when a component is unresolved.
For example, `fetch("../resources/" + name + ".json")` yields
`../resources/{}.json`. A `{}` component marks an unknown runtime value.
Concrete request exports and probe target selection skip these templates.

The AST can also follow a local variable initialized with one of these
templates into a later `fetch(variable)` call, including reads inside later
callbacks. The analysis requires a single declaration of that spelling and
only supported reads as direct `fetch` arguments. Reassignments, shadowing
and reads whose initialization order is uncertain are excluded. The check
is conservative across the file. Other uses of the same name or of `fetch`
can prevent the alias from being reported.

Note: the **fetch stage** (in `webrev-pipeline`) additionally fetches and parses
source maps and re-injects the recovered original sources as JS content, so the
extractors above run over the un-minified code too. It also follows
`<link rel="manifest">` and `navigator.serviceWorker.register(...)` references
so manifests and service workers get crawled even though neither is a
`<script src>` or `<a href>`. Responses whose URL ends in `.wasm` or whose
`Content-Type` is `application/wasm` are read as raw bytes (never decoded as
UTF-8 text) and fed to the `wasm` extractor above instead of the HTML/JS ones.

The Nuxt adapter reads an application manifest supplied as scan input, such as
a known manifest URL provided as the seed. It matches the manifest ID against
the filename and reads the `prerendered` array. The `matcher` object identifies
the schema and describes route rules. The reported routes cover the prerendered
paths listed by the build. The fixture was generated with Nuxt 4.2.2.

## URL normalization

Endpoints are normalized into route templates before being written to the
`endpoints` table, so instances collapse into routes:

```text
/users/123                              -> /users/{id}
/u/550e8400-e29b-41d4-a716-446655440000 -> /u/{uuid}
/files/deadbeefdeadbeef1234             -> /files/{hash}
/search?q=1                             -> /search
```

Raw findings keep their original URL; only the endpoints side-table is
normalized. See `webrev_core::normalize_url`.

### Evidence tier (endpoint-level confidence)

Each `Finding` already carries its own per-extractor `Confidence`
(low/medium/high) as described above, but that is a *signal* confidence
("is this really an endpoint/secret/etc."), not a statement about how the
route itself was discovered. The `endpoints` side-table instead tracks an
`EndpointConfidence` (`crates/webrev-core/src/model/endpoint.rs`): the best
evidence tier among every finding that normalized into that route, ranked

1. `observed` — seen in live dynamic-browser network traffic (`Source::Browser`
   or `Source::Active`): an actual request was made and answered.
2. `static` — parsed directly from JS/HTML/manifests/source maps
   (`Source::JsAst`, `JsRegex`, `Html`, `SourceMap`, `Manifest`): it exists
   literally in code, but may be dead, conditional, or unreachable.
3. `inferred` — produced only by collapsing concrete instances into a route
   template (`Endpoint::with_inferred_pattern`) or otherwise guessed, with no
   direct textual match.

`Endpoint::merge_from` keeps the strongest tier (and its source) whenever two
findings normalize to the same method+route, regardless of write order — a
route already `observed` on the wire is never downgraded by a later, weaker
static or inferred hit. The tier is persisted per endpoint (`webrev-storage`),
tallied in `Summary::endpoints_by_evidence_tier`, and surfaced in the JSON
report (`Endpoint::confidence`), the CLI scan summary ("Endpoint evidence"
line), the GraphML/DOT export, and the TUI Endpoints tab.

## Secret handling

`SecretExtractor` always retains the detected plaintext. Each match also receives
`fp:<16 hex>` = the first 64 bits of `HMAC-SHA256(session_key, secret)`, where
the session key is random per run and never persisted. Findings use `url = None`
so deduplication keys on the fingerprint (distinct secrets stay distinct), and
the containing file is recorded in the provenance instead.

The plaintext is attached to every secret finding (`Finding::plaintext`) and
shown in the TUI and JSON/JSONL/CSV reports without an extra flag. The fingerprint
stays the `value` for deduplication. Sessions exist only in memory; reports are
exported directly. See [security.md](security.md).

The TUI labels these fields `fingerprint` and `detected` to distinguish the
deduplication identifier from the raw candidate. Detection does not validate a
credential against its provider. The `sk-` rule requires a word boundary and a
random-looking suffix of at least 32 characters; CSS utilities such as
`mask-image-radial-to-color` must not become critical secret findings. The same
candidate filter applies to the assignment and entropy passes.

The short named-assignment pass matches the whole credential property name.
This keeps a recognized name such as `accessToken` eligible and skips a
benign suffix such as `themeToken`. The targeted negative fixture went from
five false positives to zero. The pinned SDC diagnostic held at three true
positives, zero false positives, two false negatives and three true
negatives. These measurements describe the fixtures exercised.

## Adding an extractor

1. Create `crates/webrev-extract/src/extractors/<family>/<name>.rs` implementing the
   `Extractor` trait (`name`, `priority`, `applies_to`, `extract`). Keep it pure
   and return an empty `Vec` rather than erroring on "nothing found".
2. Declare and re-export it in `extractors/mod.rs`.
3. Register it in `ExtractorRegistry::with_defaults` and update the
   `defaults_are_priority_ordered` test.
4. If it introduces a new `FindingKind`, add the variant and its `slug()` in
   `webrev-core`, the reverse mapping in `webrev-storage`'s `parse_kind`, and the
   no-op arm in the store stage.

## Adding a technology signature

Append one row to the appropriate stack-layer `SIGNATURES` table in `extractors/metadata/tech/signatures/`:

```rust
Signature { name: "Your Tech", category: "baas/db", markers: &["yourtech.io", "your-sdk"] },
```

Markers are lowercase substrings matched against `url + headers + body`. Prefer
distinctive host/SDK strings to keep false positives low.
