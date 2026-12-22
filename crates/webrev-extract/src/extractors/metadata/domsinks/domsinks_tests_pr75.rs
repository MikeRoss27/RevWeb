// PR3 #75 param-summary tests, included from `../domsinks_tests.rs`
// into the same `mod tests` scope. TECH-4's callable registry
// already covered most param-to-sink / param-to-return shapes; these
// tests pin the acceptance shapes and the gaps #75 closed:
// closure-capture sinks, `break`/`continue` invalidating a summary,
// array-literal spread calls and `arguments[i]` parameter reads.

/// PR3 #75 acceptance positives: tainted argument to a sink and
/// tainted return value to a sink, for declarations and const-bound
/// arrows, through chains and bounded recursion.
#[test]
fn pr75_param_summaries_trace_verified_flows() {
    for js in [
        "function show(x) { el.innerHTML = x; } show(location.hash);",
        "const show = (x) => { el.innerHTML = x; }; show(location.hash);",
        "const show = function (x) { el.innerHTML = x; }; show(location.hash);",
        "function id(x) { return x; } el.innerHTML = id(location.hash);",
        "const wrap = (x) => '<p>' + x + '</p>'; el.innerHTML = wrap(location.hash);",
        "function show({ body }) { el.innerHTML = body; } show({ body: location.hash });",
        "function show(...parts) { el.innerHTML = parts[0]; } show(location.hash);",
        "function b(y) { el.innerHTML = y; } function a(x) { b(x); } a(location.hash);",
        "function a(x) { b(x); } function b(y) { el.innerHTML = y; a(y); } a(location.hash);",
        "function show(x) { el.innerHTML = x; show(x); } show(location.hash);",
        "show(location.hash); function show(x) { el.innerHTML = x; }",
        // Gaps closed by #75.
        "function show(x) { switch (c) { case 1: el.innerHTML = x; break; default: break; } } show(location.hash);",
        "function show(x) { for (;;) { el.innerHTML = x; break; } } show(location.hash);",
        "function show(x) { for (let i = 0; i < 2; i++) { if (i) continue; el.innerHTML = x; } } show(location.hash);",
        "function show(x) { el.innerHTML = x; } show(...[location.hash]);",
        "function show(a, b) { el.innerHTML = b; } show(...['preset', location.hash]);",
        "function id(x) { return x; } el.innerHTML = id(...[location.hash]);",
        "function show() { el.innerHTML = arguments[0]; } show(location.hash);",
        "function show(x) { el.innerHTML = arguments[0]; } show(location.hash);",
        // Closure capture: invoked nested closures sinking a
        // captured parameter are param-to-sink flows.
        "function show(x) { items.forEach(() => { el.innerHTML = x; }); } show(location.hash);",
        "function show(x) { function inner() { el.innerHTML = x; } inner(); } show(location.hash);",
        "function show(x) { const inner = () => { el.innerHTML = x; }; inner(); } show(location.hash);",
        "function show(x) { setTimeout(() => { el.innerHTML = x; }); } show(location.hash);",
        "function show(x) { el.onclick = () => { el.innerHTML = x; }; } show(location.hash);",
        "function show(x) { button.addEventListener('click', () => { el.innerHTML = x; }); } show(location.hash);",
        "function show(x) { Promise.resolve(x).then((y) => { el.innerHTML = y; }); } show(location.hash);",
        "function show(x) { const html = x; items.forEach(() => { el.innerHTML = html; }); } show(location.hash);",
        "function show(x) { items.forEach(() => { items.forEach(() => { el.innerHTML = x; }); }); } show(location.hash);",
        "function sinkIt(html) { el.innerHTML = html; } function show(x) { items.forEach(() => sinkIt(x)); } show(location.hash);",
    ] {
        let found = traced_verified(js);
        assert!(!found.is_empty(), "{js}: {:?}", traced(js));
        // A verified call site never also reports the unverified tier.
        assert!(
            !traced(js)
                .iter()
                .any(|value| value.contains("unverified caller")),
            "{js}: {:?}",
            traced(js)
        );
    }
}

/// PR3 #75 acceptance negatives: literal-only calls, internal
/// sanitizers, shadowed/reassigned bindings, dead closures and
/// shadowed captures stay clean.
#[test]
fn pr75_param_summary_negatives_stay_clean() {
    for js in [
        "function show(x) { el.innerHTML = x; } show('preset');",
        "const show = (x) => { el.innerHTML = x; }; show('preset');",
        "function show(x) { el.innerHTML = DOMPurify.sanitize(x); } show(location.hash);",
        "function wrap(x) { return DOMPurify.sanitize(x); } el.innerHTML = wrap(location.hash);",
        "function show(x) { el.innerHTML = encodeURIComponent(x); } show(location.hash);",
        "let show = (x) => { el.innerHTML = x; }; show = () => {}; show(location.hash);",
        "function show(x) { el.innerHTML = x; } function run(show) { show(location.hash); } run(() => {});",
        "function show(x) { x = 'preset'; el.innerHTML = x; } show(location.hash);",
        // Dead closures are not invoked, so their capture is no flow.
        "function show(x) { function inner() { el.innerHTML = x; } } show(location.hash);",
        "function show(x) { const inner = () => { el.innerHTML = x; }; } show(location.hash);",
        "function show(x) { return () => { el.innerHTML = x; }; } show(location.hash);",
        // Shadowed / sanitized / overwritten captures.
        "function show(x) { items.forEach((x) => { el.innerHTML = x; }); } show(location.hash);",
        "function show(x) { items.forEach(() => { el.innerHTML = DOMPurify.sanitize(x); }); } show(location.hash);",
        "function show(x) { x = 'preset'; items.forEach(() => { el.innerHTML = x; }); } show(location.hash);",
        "function show(x) { let inner = () => { el.innerHTML = x; }; inner = () => {}; inner(); } show(location.hash);",
        // A nested plain function's `arguments` is its own.
        "function show(x) { function inner() { el.innerHTML = arguments[0]; } inner('preset'); } show(location.hash);",
        "function show() { el.innerHTML = arguments[0]; } show('preset');",
        // Non-literal spread stays unresolved (bounded, documented).
        "function show(x) { el.innerHTML = x; } const args = [location.hash]; show(...args);",
    ] {
        assert!(traced(js).is_empty(), "{js}: {:?}", traced(js));
    }
}

/// PR3 #75 caps stay bounded and honest: an over-cap body yields no
/// summary (generic propagation only), it does not hang or invent a
/// flow; mutual recursion resolves within the summary passes.
#[test]
fn pr75_summary_caps_are_bounded() {
    let filler = "log(1);".repeat(70);
    let js = format!("function show(x) {{ {filler} el.innerHTML = x; }} show(location.hash);");
    assert!(traced(&js).is_empty(), "{:?}", traced(&js));
    let js = "function a(x) { return b(x); } function b(y) { return a(y); } el.innerHTML = a(location.hash);";
    // Pure mutual recursion with no sink/return base: no flow, no hang.
    assert!(traced(js).is_empty(), "{:?}", traced(js));
}
