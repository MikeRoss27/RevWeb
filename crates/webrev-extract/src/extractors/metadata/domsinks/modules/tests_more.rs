#[test]
fn imported_sink_requires_called_unsanitized_unshadowed_argument() {
    for body in [
        "sink('safe');",
        "sink(DOMPurify.sanitize(location.hash));",
        "function unused(){sink(location.hash);}",
        "const unused=()=>sink(location.hash);",
        "{const sink=()=>{}; sink(location.hash);}",
        "sink=()=>{}; sink(location.hash);",
        "sink(...['safe'],location.hash);",
    ] {
        assert!(
            flows(&[
                (
                    "sink.js",
                    "export function sink(value){document.write(value);}"
                ),
                (
                    "main.js",
                    &format!("import {{sink}} from './sink.js'; {body}")
                ),
            ])
            .is_empty(),
            "{body}"
        );
    }
    for sink in [
        "export function sink(value){document.write(DOMPurify.sanitize(value));}",
        "export function sink(value){value='safe'; document.write(value);}",
        "export function sink(value){function unused(){document.write(value);}}",
        "export function sink(value){if(false){document.write(value);}}",
        "export function sink(value){document.write(value);} sink=()=>{};",
        "export function sink(value){document={write(){}}; document.write(value);}",
    ] {
        assert!(
            flows(&[
                ("sink.js", sink),
                (
                    "main.js",
                    "import {sink} from './sink.js'; sink(location.hash);"
                ),
            ])
            .is_empty(),
            "{sink}"
        );
    }
}

#[test]
fn function_import_names_urls_and_cycles_do_not_invent_flows() {
    for import in [
        "import {missing as source} from './source.js';",
        "import {source} from './missing.js';",
        "import source from './source.js';",
        "import {source} from 'source.js';",
    ] {
        assert!(
            flows(&[
                (
                    "source.js",
                    "export function source(){return location.hash;}"
                ),
                ("main.js", &format!("{import} eval(source());")),
            ])
            .is_empty(),
            "{import}"
        );
    }
    assert_eq!(
        flows(&[
            (
                "source.js",
                "import {other} from './other.js'; export function source(){return other();}"
            ),
            (
                "other.js",
                "import {source} from './source.js'; export function other(){return source();}"
            ),
            (
                "main.js",
                "import {source} from './source.js'; eval(source());"
            ),
        ]),
        [] as [webrev_core::Finding; 0]
    );
    assert_eq!(
        flows(&[
            ("source.js", "export const data=location.hash;"),
            (
                "main.js",
                "import {data} from './source.js'; function unused(){eval(data);}"
            ),
        ]),
        [] as [webrev_core::Finding; 0]
    );
}

#[test]
fn module_cap_precedes_session_filter_and_parse_failures_consume_budget() {
    let mut capped = inputs(&[("source.js", "export const payload=location.hash;")]);
    let foreign_session = SessionId::new();
    for index in 1..MAX_MODULES {
        let mut input = capped[0].clone();
        input.session_id = foreign_session;
        input.url = Some(format!("https://example.test/foreign-{index}.js"));
        capped.push(input);
    }
    let mut beyond = capped[0].clone();
    beyond.url = Some("https://example.test/sink.js".to_owned());
    beyond.body = "import {payload} from './source.js'; eval(payload);".to_owned();
    capped.push(beyond);
    assert_eq!(
        DomSinkExtractor::extract_modules(&capped),
        [] as [webrev_core::Finding; 0]
    );

    let mut budget = inputs(&[(
        "bad.js",
        &format!("???{}", " ".repeat(MAX_MODULE_BYTES - 3)),
    )]);
    for index in 1..(MAX_TOTAL_BYTES / MAX_MODULE_BYTES) {
        let mut input = budget[0].clone();
        input.url = Some(format!("https://example.test/bad-{index}.js"));
        budget.push(input);
    }
    let session = budget[0].session_id;
    let mut trailing = inputs(&[
        ("source.js", "export const payload=location.hash;"),
        (
            "sink.js",
            "import {payload} from './source.js'; eval(payload);",
        ),
    ]);
    for input in &mut trailing {
        input.session_id = session;
    }
    budget.extend(trailing);
    assert_eq!(
        DomSinkExtractor::extract_modules(&budget),
        [] as [webrev_core::Finding; 0]
    );
}

#[test]
fn mutable_captures_are_not_assumed_stable_across_exported_calls() {
    assert_eq!(flows(&[
        ("source.js", "let value=location.hash; export function clear(){value='safe';} export function source(){return value;}"),
        ("main.js", "import {clear,source} from './source.js'; clear(); eval(source());"),
    ]), [] as [webrev_core::Finding; 0]);
}

#[test]
fn literal_live_call_branches_still_link() {
    for body in [
        "if(true){eval(source());}",
        "if(false){}else{eval(source());}",
        "true ? eval(source()) : 0;",
    ] {
        assert_eq!(
            flows(&[
                (
                    "source.js",
                    "export function source(){return location.hash;}"
                ),
                (
                    "main.js",
                    &format!("import {{source}} from './source.js'; {body}")
                ),
            ])
            .len(),
            1,
            "{body}"
        );
    }
}

const SINK: &str = "import {payload} from './source.js'; document.write(payload);";

fn labels(source: &str, sink: &str) -> Vec<String> {
    flows(&[("source.js", source), ("sink.js", sink)])
        .into_iter()
        .map(|finding| finding.value)
        .collect()
}

#[test]
fn document_location_is_the_same_source_as_location() {
    assert_eq!(
        labels(
            "export var payload = document.location.search.substr(1);",
            SINK
        ),
        ["DOM XSS: location.search -> substr -> document.write"]
    );
}

#[test]
fn top_level_if_merges_arms_with_may_taint() {
    // Hoisted `var` in either arm, and a window.name guard, keep the export.
    for source in [
        "if (document.referrer == '') { location.href = 'x'; } else { var payload = document.referrer; }\nexport {payload};",
        "if (window.name == '') { window.name = 'x'; }\nvar payload = window.name;\nexport {payload};",
        "var payload = location.hash;\nif (cond) { payload = 'safe'; }\nexport {payload};",
    ] {
        assert_eq!(labels(source, SINK).len(), 1, "{source}");
    }
    // Unsupported statements and block-scoped declarations withdraw the summary.
    for source in [
        "if (c) { for (const x of y) {} }\nvar payload = location.hash;\nexport {payload};",
        "if (c) { let payload = location.hash; }\nexport {payload};",
        "if (c) { try {} catch (e) {} }\nvar payload = location.hash;\nexport {payload};",
    ] {
        assert!(labels(source, SINK).is_empty(), "{source}");
    }
}

#[test]
fn function_summaries_follow_branches_loops_and_local_helpers() {
    let sink = "import {source} from './source.js'; document.write(source());";
    for source in [
        // Early return inside a branch.
        "export function source() { if (document.referrer == '') { location.href = 'x'; } else { var p = document.referrer; return p; } }",
        // Helper declared inside the body, with a loop.
        "export function source() { function find(n) { var parts = document.cookie.split(';'); for (var i = 0; i < parts.length; i++) { if (parts[i].indexOf(n) == 0) { return parts[i].substr(n.length); } } } return find('a'); }",
        // Module-level helper called from the exported function.
        "function find(n) { var parts = document.cookie.split(';'); for (var i = 0; i < parts.length; i++) { return parts[i]; } }\nexport function source() { var v = find('a'); return v; }",
        // Property write to a global does not disable the summary.
        "export function source() { if (window.name == '') { window.name = 'x'; } return window.name; }",
    ] {
        assert_eq!(labels(source, sink).len(), 1, "{source}");
    }
    // TECH-4: switch arms and block-scoped branch declarations are
    // summarized (may-taint merge), like branches and loops.
    for source in [
        "export function source() { var p = location.hash; switch (p) { default: return p; } }",
        "export function source() { if (c) { let p = location.hash; return p; } return 'x'; }",
    ] {
        assert_eq!(labels(source, sink).len(), 1, "{source}");
    }
    // A top-level return that is not last is still dropped.
    {
        let source = "export function source() { return 'a'; return location.hash; }";
        assert!(labels(source, sink).is_empty(), "{source}");
    }
}

/// TECH-4 cross-module: exported object/class/arrow callables resolve
/// in the importing module, including dispatch on the imported table.
#[test]
fn tech4_cross_module_callable_shapes() {
    for (source, sink) in [
        (
            "export const handlers = { render(x) { el.innerHTML = x; } };",
            "import { handlers } from './source.js'; handlers.render(location.hash);",
        ),
        (
            "export const handlers = { a(x) { el.innerHTML = x; }, b(x) { log(x); } };",
            "import { handlers } from './source.js'; handlers[type](location.hash);",
        ),
        (
            "export class Widget { render(x) { el.innerHTML = x; } }",
            "import { Widget } from './source.js'; const w = new Widget(); w.render(location.hash);",
        ),
        (
            "export const show = x => { el.innerHTML = x; };",
            "import { show } from './source.js'; show(location.hash);",
        ),
        (
            "export default { render(x) { el.innerHTML = x; } };",
            "import handlers from './source.js'; handlers.render(location.hash);",
        ),
        (
            "export const wrap = x => x.slice(1);",
            "import { wrap } from './source.js'; el.innerHTML = wrap(location.hash);",
        ),
        (
            "const handlers = { render(x) { el.innerHTML = x; } }; export { handlers };",
            "import { handlers as h } from './source.js'; h[type](location.hash);",
        ),
    ] {
        let found = flows(&[("source.js", source), ("sink.js", sink)]);
        assert!(
            found.iter().any(|f| f.value.starts_with("DOM XSS")),
            "{source} // {sink}: {found:?}"
        );
    }
    // Sanitizer in the exported callee stays clean across the boundary.
    let found = flows(&[
        (
            "source.js",
            "export const clean = x => DOMPurify.sanitize(x);",
        ),
        (
            "sink.js",
            "import { clean } from './source.js'; el.innerHTML = clean(location.hash);",
        ),
    ]);
    assert!(
        !found.iter().any(|f| f.value.starts_with("DOM XSS")),
        "{found:?}"
    );
}
