use super::{estimated_depth, parse_js, JsSyntaxKind, MAX_AST_DEPTH};

#[test]
fn cascade_parses_each_grammar() {
    // Plain module JS.
    let p = parse_js(
        "import x from './x.js'; el.innerHTML = location.hash;",
        None,
    )
    .expect("module");
    assert_eq!(p.kind, JsSyntaxKind::EsModule);
    // TypeScript annotations (source-map original): module grammar
    // rejects, TS accepts. Extension hint and no hint both work.
    let ts = "const el: HTMLElement = document.body; el.innerHTML = location.hash;";
    assert_eq!(
        parse_js(ts, Some("webpack://./src/app.ts")).map(|p| p.kind),
        Some(JsSyntaxKind::TypeScript)
    );
    assert_eq!(
        parse_js(ts, None).map(|p| p.kind),
        Some(JsSyntaxKind::TypeScript)
    );
    // TSX: generic arrow + JSX needs the tsx grammar.
    let tsx = "const f = <T,>(v: T) => <div>{String(v)}</div>; \
               const el = document.body; el.innerHTML = location.hash;";
    assert_eq!(
        parse_js(tsx, Some("src/App.tsx")).map(|p| p.kind),
        Some(JsSyntaxKind::Tsx)
    );
    // Classic script: `with` and top-level `return` are not module
    // grammar.
    let script = "with (document) { body.innerHTML = location.hash; }";
    assert_eq!(
        parse_js(script, None).map(|p| p.kind),
        Some(JsSyntaxKind::EsScript)
    );
    let cjs = "if (!x) return; el.innerHTML = location.hash;";
    assert_eq!(
        parse_js(cjs, Some("index.cjs")).map(|p| p.kind),
        Some(JsSyntaxKind::EsScript)
    );
    // JSX in a plain .js module now parses for every extractor.
    assert!(parse_js("const el = <div className='x'/>;", Some("a.js")).is_some());
}

#[test]
fn cascade_rejects_invalid_js_in_every_grammar() {
    // A later grammar must not "recover" invalid JS into an AST.
    for src in [
        "const x = ; el.innerHTML = location.hash;",
        "function f( { el.innerHTML = location.hash; }",
        "el.innerHTML = location.hash; }}}",
        "const s = 'unterminated; el.innerHTML = location.hash;",
    ] {
        assert!(parse_js(src, None).is_none(), "must reject: {src}");
        assert!(parse_js(src, Some("a.ts")).is_none(), "must reject: {src}");
        assert!(parse_js(src, Some("a.tsx")).is_none(), "must reject: {src}");
    }
}

#[test]
fn deep_sources_are_refused_before_parsing() {
    for source in [
        format!(
            "el.innerHTML = {}location.hash{};",
            "(".repeat(100_000),
            ")".repeat(100_000)
        ),
        format!(
            "el.innerHTML = {};",
            vec!["location.hash"; 100_000].join("+")
        ),
        format!("el.innerHTML = location{};", ".hash".repeat(100_000)),
        format!(
            "{}el.innerHTML = location.hash;{}",
            "if(a){".repeat(100_000),
            "}".repeat(100_000)
        ),
        format!("const x = {};", vec!["a"; 100_000].join("=>")),
        format!("const x = {}a;", "typeof ".repeat(100_000)),
        format!("const x = a{};", " instanceof B".repeat(100_000)),
        format!(
            "const x = <div a={{{}1{}}} />;",
            "(".repeat(100_000),
            ")".repeat(100_000)
        ),
        format!("const x = <div a={{{}}} />;", vec!["1"; 100_000].join("+")),
        format!(
            "const x = é / {}a{} / 1;",
            "(".repeat(100_000),
            ")".repeat(100_000)
        ),
    ] {
        assert!(estimated_depth(&source) > MAX_AST_DEPTH);
        assert!(parse_js(&source, None).is_none());
    }
}

#[test]
fn ordinary_code_and_brackets_in_strings_stay_under_the_bound() {
    for source in [
        "const s = '((((((((((((((';",
        "const t = `a ${b + `c ${d}`} e`;",
        "function f(a) { return a ? a.b.c : d.e; }",
        "const re = /[(]{2,}/g; const x = a / b / c;",
        // A long but segmented bundle-like statement list.
        &vec!["x = a + b + c;"; 5_000].join(" "),
        &format!(
            "el.innerHTML = {}location.hash{};",
            "(".repeat(64),
            ")".repeat(64)
        ),
        // Many flat JSX siblings are wide, not deep.
        &format!("const x = <div>{}</div>;", "<span>a</span>".repeat(500)),
    ] {
        assert!(
            estimated_depth(source) <= MAX_AST_DEPTH,
            "{source:.60} estimated {}",
            estimated_depth(source)
        );
    }
}
