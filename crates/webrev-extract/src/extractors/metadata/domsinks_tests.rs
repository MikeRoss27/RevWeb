use super::*;
use webrev_core::SessionId;

fn run(js: &str) -> Vec<Finding> {
    let input = ExtractInput::new(
        SessionId::new(),
        Some("https://t/app.js".into()),
        ContentKind::JavaScript,
        js,
    );
    DomSinkExtractor::new().extract(&input)
}

fn find_value<'a>(found: &'a [Finding], needle: &str) -> Option<&'a Finding> {
    found.iter().find(|f| f.value.contains(needle))
}

#[test]
fn patterns_compile() {
    let _ = DomSinkExtractor::new();
}

#[test]
fn taint_ast_prefilter_requires_both_source_and_sink_hints() {
    let extractor = DomSinkExtractor::new();
    assert!(should_run_taint_ast(
        "const input = location.hash; node.innerHTML = input;",
        &extractor.message,
        &extractor.navigation_sink_hint
    ));
    assert!(should_run_taint_ast(
        "window.addEventListener('message', e => { node.innerHTML = e.data; });",
        &extractor.message,
        &extractor.navigation_sink_hint
    ));
    assert!(should_run_taint_ast(
        "addEventListener('message', e => { node.innerHTML = e.data; });",
        &extractor.message,
        &extractor.navigation_sink_hint
    ));
    assert!(should_run_taint_ast(
        "onmessage = e => { node.innerHTML = e.data; };",
        &extractor.message,
        &extractor.navigation_sink_hint
    ));
    assert!(!should_run_taint_ast(
        "const count = items.length; node.innerHTML = '<b>static</b>';",
        &extractor.message,
        &extractor.navigation_sink_hint
    ));
    assert!(!should_run_taint_ast(
        "const input = location.hash; render(input);",
        &extractor.message,
        &extractor.navigation_sink_hint
    ));
}

#[test]
fn taint_ast_prefilter_is_case_insensitive_and_does_not_change_fallback_leads() {
    let extractor = DomSinkExtractor::new();
    assert!(should_run_taint_ast(
        "const value = DOCUMENT.COOKIE; node.INNERHTML = value;",
        &extractor.message,
        &extractor.navigation_sink_hint
    ));
    assert!(should_run_taint_ast(
        "const source = document . cookie; window . location . href = source;",
        &extractor.message,
        &extractor.navigation_sink_hint
    ));
    let found = run("node.innerHTML = userInput;");
    assert!(find_value(&found, "dom sink (unverified source)").is_some());
}

#[test]
fn traces_direct_source_to_sink_as_high() {
    let found = run("el.innerHTML = location.hash;");
    let f =
        find_value(&found, "DOM XSS: location.hash -> el.innerHTML").expect("traced flow finding");
    assert_eq!(f.confidence, Confidence::High);
    assert_eq!(f.kind, FindingKind::Config);
    assert_eq!(f.provenance.source, Source::JsAst);
    // The regex lead for this sink is suppressed by the traced span.
    assert!(!found
        .iter()
        .any(|f| f.value.contains("dom sink (unverified source)")));
}

#[test]
fn traces_variable_assignment_as_medium() {
    let js = "const dirty = location.search; el.innerHTML = dirty;";
    let found = run(js);
    let f = find_value(&found, "DOM XSS: location.search -> el.innerHTML")
        .expect("traced flow via variable");
    assert_eq!(f.confidence, Confidence::Medium);
    assert_eq!(f.provenance.source, Source::JsAst);
}

#[test]
fn traces_concatenation_as_medium() {
    let found = run(r#"document.write("<h1>" + document.cookie + "</h1>");"#);
    let f = find_value(&found, "DOM XSS: document.cookie -> document.write")
        .expect("traced flow via concat");
    assert_eq!(f.confidence, Confidence::Medium);
}

#[test]
fn traces_decoder_and_method_chain() {
    let found = run("el.innerHTML = decodeURIComponent(location.hash.slice(1));");
    let f = find_value(
        &found,
        "DOM XSS: location.hash -> slice -> decodeURIComponent -> el.innerHTML",
    )
    .expect("decoder/method chain preserves taint");
    assert_eq!(f.confidence, Confidence::Medium);
}

#[test]
fn traces_new_url_search_params_get() {
    let found = run("el.innerHTML = new URL(location).searchParams.get('x');");
    let f = find_value(
        &found,
        "DOM XSS: location -> new URL -> get -> el.innerHTML",
    )
    .expect("new URL(location).searchParams.get(...) must stay tainted");
    assert_eq!(f.confidence, Confidence::Medium);

    let found = run("el.innerHTML = new URLSearchParams(location.search).get('x');");
    let f = find_value(
        &found,
        "DOM XSS: location.search -> new URLSearchParams -> get -> el.innerHTML",
    )
    .expect("new URLSearchParams(location.search).get(...) must stay tainted");
    assert_eq!(f.confidence, Confidence::Medium);
}

#[test]
fn traces_logical_or_and_nullish_fallback_as_medium() {
    let or_found = run("el.innerHTML = location.hash || 'default';");
    find_value(&or_found, "DOM XSS: location.hash -> el.innerHTML")
        .expect("`tainted || default` must still trace the tainted operand");

    let nullish_found = run("el.innerHTML = location.hash ?? 'default';");
    find_value(&nullish_found, "DOM XSS: location.hash -> el.innerHTML")
        .expect("`tainted ?? default` must still trace the tainted operand");
}

#[test]
fn numeric_and_boolean_string_methods_break_string_taint() {
    let found = run(
        r#"const input = location.href.substring(1); const index = input.search(/f(oo*)/g); if (index >= 0) document.write("found " + index);"#,
    );
    assert!(
        !found.iter().any(|f| f.value.starts_with("DOM XSS:")),
        "numeric search result must not be treated as tainted markup: {found:?}"
    );

    let length = run("el.innerHTML = String(location.hash.length);");
    assert!(
        !length.iter().any(|f| f.value.starts_with("DOM XSS:")),
        "numeric length property must not be treated as tainted markup: {length:?}"
    );
}

#[test]
fn traces_dynamic_event_handler_attribute_sinks() {
    let found = run(
        r#"node.setAttribute("onclick", location.search.substring(1)); node.onmouseover = location.hash;"#,
    );
    assert!(find_value(
        &found,
        "DOM XSS: location.search -> substring -> setAttribute(onclick)"
    )
    .is_some(), "findings: {found:?}");
    assert!(find_value(
        &found,
        "DOM XSS: location.hash -> event handler onmouseover"
    )
    .is_some());
}

#[test]
fn ignores_non_event_setattribute_names_as_sinks() {
    let found = run(r#"node.setAttribute("class", location.search);"#);
    assert!(!found.iter().any(|f| f.value.starts_with("DOM XSS:")));
}

#[test]
fn traces_eval_and_new_function_and_insert_adjacent() {
    let js = r"
            eval(location.hash);
            const f = new Function(location.search);
            node.insertAdjacentHTML('beforeend', document.referrer);
        ";
    let found = run(js);
    assert!(find_value(&found, "DOM XSS: location.hash -> eval").is_some());
    assert!(find_value(&found, "DOM XSS: location.search -> new Function").is_some());
    assert!(
        find_value(&found, "-> node.insertAdjacentHTML").is_some(),
        "insertAdjacentHTML flow, got {:?}",
        found.iter().map(|f| &f.value).collect::<Vec<_>>()
    );
}

#[test]
fn traces_location_navigation_sink() {
    let found = run("window.location.href = location.hash;");
    let f = find_value(&found, "DOM XSS: location.hash -> location.href")
        .expect("navigation sink flow");
    assert_eq!(f.confidence, Confidence::High);
}

#[test]
fn traces_dangerously_set_inner_html() {
    let js = "const x = location.hash; const r = <div dangerouslySetInnerHTML={{__html: x}} />;";
    let found = run(js);
    let f = find_value(&found, "DOM XSS: location.hash -> dangerouslySetInnerHTML")
        .expect("React sink flow");
    assert_eq!(f.confidence, Confidence::Medium);
    assert_eq!(f.provenance.source, Source::JsAst);
}

#[test]
fn traces_postmessage_handler_param() {
    let js = "window.addEventListener('message', function (e) { el.innerHTML = e.data; });";
    let found = run(js);
    let f = find_value(&found, "DOM XSS: event.data -> el.innerHTML")
        .expect("postMessage data flows to sink");
    assert_eq!(f.confidence, Confidence::Medium);
    // The receiver itself is still flagged (no origin check).
    assert!(found
        .iter()
        .any(|f| f.value.starts_with("postMessage receiver (no origin check")));
}

#[test]
fn traces_global_message_listener_and_onmessage_with_transformations() {
    let listener =
        run("addEventListener('message', e => { node.innerHTML = decodeURIComponent(e.data); });");
    assert!(find_value(
        &listener,
        "DOM XSS: event.data -> decodeURIComponent -> node.innerHTML"
    )
    .is_some());

    let property = run("onmessage = e => { node.innerHTML = e.data; };");
    assert!(find_value(&property, "DOM XSS: event.data -> node.innerHTML").is_some());
}

#[test]
fn constant_sink_is_only_a_low_lead_never_traced() {
    let found = run(r#"el.innerHTML = "<b>constant</b>";"#);
    // No traced path.
    assert!(!found.iter().any(|f| f.value.starts_with("DOM XSS:")));
    assert!(found.iter().all(|f| f.confidence != Confidence::High));
    // A Low unverified lead keeps recall.
    let lead = find_value(&found, "dom sink (unverified source)").expect("low lead");
    assert_eq!(lead.confidence, Confidence::Low);
    assert_eq!(lead.provenance.source, Source::JsRegex);
}

#[test]
fn untraced_sink_with_unknown_variable_is_low_lead() {
    // `userInput` has no tainted origin: a lead, not a traced path.
    let found = run("el.innerHTML = userInput;");
    assert!(!found.iter().any(|f| f.value.starts_with("DOM XSS:")));
    assert!(find_value(&found, "dom sink (unverified source)").is_some());
}

#[test]
fn sanitizer_breaks_html_taint_and_transformations_are_traced() {
    let safe = run("el.innerHTML = DOMPurify.sanitize(location.hash);");
    assert!(
        safe.is_empty(),
        "sanitized flow should not create an XSS lead: {safe:?}"
    );
    let unsafe_flow = run("el.innerHTML = decodeURIComponent(location.hash);");
    assert!(unsafe_flow.iter().any(|f| f
        .value
        .contains("location.hash -> decodeURIComponent -> el.innerHTML")));
}

#[test]
fn entity_encoding_replace_chain_breaks_html_taint() {
    // Mirrors `sak3y/snippet_179`: a hand-rolled entity-encoding chain that
    // escapes both `<` and `>` (plus `&`) genuinely neutralizes XSS.
    let safe = run(
        r"s.innerHTML = location.hash.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');",
    );
    assert!(
        safe.is_empty(),
        "complete entity-encoding chain should not create an XSS lead: {safe:?}"
    );
}

#[test]
fn partial_entity_encoding_replace_chain_still_traces() {
    // Only `&` is escaped; `<`/`>` still reach innerHTML, so this must still
    // be flagged — proves the chain recognition isn't overly permissive.
    let found = run(r"s.innerHTML = location.hash.replace(/&/g, '&amp;');");
    assert!(find_value(&found, "DOM XSS:").is_some(), "{found:?}");
}

#[test]
fn unrelated_single_replace_call_does_not_break_taint() {
    // A single `.replace()` call that isn't an entity-encoding escape is an
    // ordinary string transformation; taint must still propagate to the sink.
    let found = run(r"s.innerHTML = location.search.replace('a', 'b');");
    assert!(find_value(&found, "DOM XSS:").is_some(), "{found:?}");
}

#[test]
fn detects_wasm() {
    let js = r#"fetch("/app.wasm"); WebAssembly.instantiateStreaming(resp);"#;
    let found = run(js);
    assert!(find_value(&found, "WebAssembly module reference").is_some());
    assert!(find_value(&found, "WebAssembly instantiation").is_some());
}

#[test]
fn postmessage_without_origin_is_medium() {
    let js = r"window.addEventListener('message', function (e) { handle(e.data); });";
    let found = run(js);
    let f = found
        .iter()
        .find(|f| f.value.starts_with("postMessage receiver"))
        .expect("postMessage finding");
    assert_eq!(f.confidence, Confidence::Medium);
    assert!(f.value.contains("no origin check"));
}

#[test]
fn postmessage_with_origin_is_low() {
    let js = r"window.addEventListener('message', function (e) { if (e.origin !== OK) return; handle(e.data); });";
    let found = run(js);
    let f = found
        .iter()
        .find(|f| f.value.starts_with("postMessage receiver"))
        .expect("postMessage finding");
    assert_eq!(f.confidence, Confidence::Low);
}

#[test]
fn negative_and_dedup() {
    // No sinks here.
    assert_eq!(run("const total = a + b; renderSafely(total);"), Vec::new());
    // Two identical traced sinks collapse to one finding.
    let js = "a.innerHTML = location.hash;\na.innerHTML = location.hash;";
    assert_eq!(run(js).len(), 1);
}

#[test]
fn unparseable_returns_empty_not_error() {
    assert_eq!(run("function (() {{{ <<< "), Vec::new());
}

fn traced(js: &str) -> Vec<String> {
    run(js)
        .into_iter()
        .map(|f| f.value)
        .filter(|value| value.starts_with("DOM XSS"))
        .collect()
}

#[test]
fn local_function_parameter_and_return_flows_are_traced() {
    let found = run("function show(x) { document.body.innerHTML = x; }\nshow(location.hash);");
    let flow = find_value(&found, "DOM XSS: location.hash -> document.body.innerHTML")
        .expect("argument flows into the local sink");
    assert_eq!(flow.confidence, Confidence::Medium);
    assert_eq!(
        traced("function get() { return location.hash; }\ndocument.write(get());"),
        ["DOM XSS: location.hash -> document.write"]
    );
    assert_eq!(
        traced("function show(a, b) { document.write(b); }\nshow('x', location.search);"),
        ["DOM XSS: location.search -> document.write"]
    );
}

#[test]
fn local_function_flows_respect_arguments_shadowing_and_sanitizers() {
    for js in [
        // Safe argument, tainted argument in the wrong position, sanitizer in the callee.
        "function show(x) { document.body.innerHTML = x; }\nshow('safe');",
        "function show(a, b) { document.body.innerHTML = b; }\nshow(location.hash, 'x');",
        "function show(x) { el.innerHTML = DOMPurify.sanitize(x); }\nshow(location.hash);",
        // The callee name is rebound, a parameter, or redeclared in a nested scope.
        "function show(x) { el.innerHTML = x; }\nshow = safeShow;\nshow(location.hash);",
        "function show(x) { el.innerHTML = x; }\nfunction run(show) { show(location.hash); }",
        "function show(x) { el.innerHTML = x; }\nfunction run() { function show(y) { log(y); } show(location.hash); }",
        // A helper that never reaches a sink or returns a tainted value.
        "function show(x) { log(x); }\nel.innerHTML = 'a'; show(location.hash);",
        "function get() { return 'a'; }\ndocument.write(get());",
    ] {
        assert!(traced(js).is_empty(), "{js}: {:?}", traced(js));
    }
}

/// TECH-4: arrow/function-expression helpers assigned to a name are
/// summarized like declarations.
#[test]
fn arrow_and_function_expression_helpers_are_followed() {
    for js in [
        "const show = x => { document.body.innerHTML = x; };\nshow(location.hash);",
        "const show = function (x) { document.body.innerHTML = x; };\nshow(location.hash);",
        "let show; show = x => { document.body.innerHTML = x; };\nshow(location.hash);",
    ] {
        assert_eq!(traced(js).len(), 1, "{js}: {:?}", traced(js));
    }
}

/// BUG-5: deeply nested hostile JS used to overflow the stack inside swc
/// (abort, uncatchable). The AST pass is now refused up front and the
/// regex fallback still reports the sink as an unverified lead; moderate
/// nesting keeps the traced flow.
#[test]
fn deeply_nested_js_is_refused_not_fatal() {
    for js in [
        format!(
            "el.innerHTML = {}location.hash{};",
            "(".repeat(100_000),
            ")".repeat(100_000)
        ),
        format!("el.innerHTML = {};", vec!["location.hash"; 100_000].join("+")),
        format!(
            "{}el.innerHTML = location.hash;{}",
            "if(a){".repeat(50_000),
            "}".repeat(50_000)
        ),
    ] {
        let found = run(&js);
        assert!(
            find_value(&found, "innerHTML").is_some(),
            "regex fallback lead expected, got {} findings",
            found.len()
        );
    }
    let moderate = format!(
        "el.innerHTML = {}location.hash{};",
        "(".repeat(32),
        ")".repeat(32)
    );
    assert!(
        find_value(&run(&moderate), "DOM XSS: location.hash ->").is_some(),
        "moderate nesting must keep the traced flow"
    );
}

// ---- TECH-1: classify() expression-form coverage ----

#[test]
fn tech1_ternary_optional_chain_await_sequence_propagate() {
    for js in [
        "el.innerHTML = cond ? location.hash : 'safe';",
        "el.innerHTML = cond ? 'safe' : location.hash;",
        "el.innerHTML = window?.location?.hash;",
        "const v = location.hash; el.innerHTML = v?.slice(1);",
        "async function f() { el.innerHTML = await location.hash; }",
        "el.innerHTML = (log(1), location.hash);",
        "el.innerHTML = cond ? DOMPurify.sanitize(location.hash) : location.search;",
    ] {
        assert!(!traced(js).is_empty(), "expected flow: {js}");
    }
    for js in [
        "el.innerHTML = cond ? 'a' : 'b';",
        // Constant test prunes the dead (tainted) branch.
        "el.innerHTML = true ? 'safe' : location.hash;",
        "el.innerHTML = false ? location.hash : 'safe';",
        "el.innerHTML = (location.hash, 'safe');",
        "el.innerHTML = cond ? DOMPurify.sanitize(location.hash) : 'safe';",
    ] {
        assert!(traced(js).is_empty(), "unexpected flow: {js}: {:?}", traced(js));
    }
}

#[test]
fn tech1_compound_assignment_and_computed_members() {
    for js in [
        "el.innerHTML += location.hash;",
        "el['innerHTML'] = location.hash;",
        "el[`innerHTML`] = location['hash'];",
        "let x = 'a'; x += location.hash; el.innerHTML = x;",
        "let x = location.hash; x += 'a'; el.innerHTML = x;",
        "let x; x ||= location.hash; el.innerHTML = x;",
        "let x = location.hash; x ||= 'a'; el.innerHTML = x;",
        "let x; el.innerHTML = (x = location.hash);",
        "let x = 'a'; el.innerHTML = (x += location.hash);",
        "location.href += location.hash;",
    ] {
        assert!(!traced(js).is_empty(), "expected flow: {js}");
    }
    for js in [
        "el.innerHTML += 'static';",
        "el['innerHTML'] = 'static';",
        "let x = location.hash; x = 'clean'; el.innerHTML = x;",
        // Numeric compound op coerces to number: taint is gone.
        "let x = location.hash; x -= 1; el.innerHTML = x;",
        "el.innerHTML -= location.hash;",
    ] {
        assert!(traced(js).is_empty(), "unexpected flow: {js}: {:?}", traced(js));
    }
}

#[test]
fn tech1_non_string_forms_stay_clean() {
    for js in [
        "el.innerHTML = typeof location.hash;",
        "el.innerHTML = !location.hash;",
        "el.innerHTML = location.hash === 'x';",
        "el.innerHTML = location.hash.length;",
        "el.innerHTML = location.hash - 1;",
        "el.innerHTML = -location.hash;",
        "el.innerHTML = void location.hash;",
        "function* g() { el.innerHTML = yield location.hash; }",
        "el.innerHTML = class { static x = location.hash };",
    ] {
        assert!(traced(js).is_empty(), "unexpected flow: {js}: {:?}", traced(js));
    }
}

#[test]
fn tech1_tagged_template_and_new_propagate() {
    for js in [
        "el.innerHTML = fmt`<b>${location.hash}</b>`;",
        "const u = new URL(location.hash); el.innerHTML = u.href;",
        "const w = new Wrapper(location.hash); el.innerHTML = w.value;",
        "el.innerHTML = new Wrapper(location.hash).value;",
    ] {
        assert!(!traced(js).is_empty(), "expected flow: {js}");
    }
    for js in [
        "el.innerHTML = fmt`<b>${'static'}</b>`;",
        "el.innerHTML = new Number(location.hash);",
        "el.innerHTML = new Date(location.hash);",
    ] {
        assert!(traced(js).is_empty(), "unexpected flow: {js}: {:?}", traced(js));
    }
}

// ---- TECH-2: source/sink catalogue and controllability tiers ----

#[test]
fn tech2_storage_history_name_sources_are_conditional_medium() {
    for js in [
        "el.innerHTML = localStorage.getItem('k');",
        "el.innerHTML = sessionStorage.getItem('k');",
        "el.innerHTML = localStorage.token;",
        "el.innerHTML = window.localStorage['token'];",
        "el.innerHTML = history.state;",
        "el.innerHTML = window.name;",
        "el.innerHTML = document.cookie;",
        "el.innerHTML = document.referrer;",
    ] {
        let found = run(js);
        let flow = found
            .iter()
            .find(|f| f.value.starts_with("DOM XSS:"))
            .unwrap_or_else(|| panic!("expected flow: {js}: {found:?}"));
        assert_eq!(
            flow.confidence,
            Confidence::Medium,
            "conditional source must not be High: {js}"
        );
    }
    // Direct source stays High; literal storage write/read of a constant
    // key with a sanitizer, and non-source location parts, stay clean.
    let found = run("el.innerHTML = location.hash;");
    assert_eq!(
        find_value(&found, "DOM XSS:").expect("flow").confidence,
        Confidence::High
    );
    for js in [
        "el.innerHTML = DOMPurify.sanitize(localStorage.getItem('k'));",
        "el.innerHTML = location.origin;",
        "el.innerHTML = location.protocol;",
        "localStorage.setItem('k', location.hash); el.innerHTML = 'static';",
        // Shadowed globals are not sources.
        "function f(localStorage) { el.innerHTML = localStorage.getItem('k'); }",
        "function f(location) { el.innerHTML = location.hash; }",
        "const document = makeDoc(); el.innerHTML = document.cookie;",
    ] {
        assert!(traced(js).is_empty(), "unexpected flow: {js}: {:?}", traced(js));
    }
}

#[test]
fn tech2_new_sinks() {
    for js in [
        "frame.srcdoc = location.hash;",
        "el.setHTMLUnsafe(location.hash);",
        "el.setAttribute('srcdoc', location.hash);",
        "a.setAttribute('href', location.hash);",
        "a.href = location.hash;",
        "form.action = location.hash;",
        "button.formAction = location.hash;",
        "iframe.src = location.hash;",
        "setTimeout(location.hash, 0);",
        "window.setInterval(location.hash, 0);",
        "location.assign(location.hash);",
        "window.location.replace(location.hash);",
        "window.open(location.hash);",
        "$('#x').html(location.hash);",
        "$('#x').append(location.hash);",
        "$el.prepend(location.hash);",
        "$(location.hash);",
        "jQuery(location.hash);",
        "range.createContextualFragment(location.hash);",
        "el.innerHTML = new URLSearchParams(location.search).get('q');",
    ] {
        assert!(!traced(js).is_empty(), "expected flow: {js}");
    }
    for js in [
        "frame.srcdoc = '<p>static</p>';",
        "el.setHTMLUnsafe('<p>static</p>');",
        "a.href = '/static';",
        "model.action = location.hash;",
        "img.src = location.hash;",
        "setTimeout(() => render(location.hash), 0);",
        "location.assign('/static');",
        // DOM append/before insert text nodes, not HTML.
        "el.append(location.hash);",
        "el.before(location.hash);",
        "$('#x').html('<b>static</b>');",
        "$('#static');",
        "el.textContent = location.hash;",
        "el.innerText = location.hash;",
    ] {
        assert!(traced(js).is_empty(), "unexpected flow: {js}: {:?}", traced(js));
    }
}

#[test]
fn tech2_fixed_navigation_prefix_is_not_a_flow() {
    for js in [
        "a.href = '/redirect?to=' + location.hash;",
        "a.href = `#${location.hash}`;",
        "a.href = 'https://example.com/u/' + location.hash;",
        "const u = '/x?next=' + location.search; location.href = u;",
    ] {
        assert!(traced(js).is_empty(), "unexpected flow: {js}: {:?}", traced(js));
    }
    for js in [
        // Partial scheme can still be completed into javascript:.
        "a.href = 'java' + location.hash;",
        "a.href = location.hash + '/x';",
        // The same value into an HTML sink is still a flow.
        "el.innerHTML = '/redirect?to=' + location.hash;",
    ] {
        assert!(!traced(js).is_empty(), "expected flow: {js}");
    }
}

// ---- TECH-3: heap/container taint ----

#[test]
fn tech3_heap_propagation_forms() {
    for js in [
        "const o = {}; o.p = location.hash; el.innerHTML = o.p;",
        "const o = { p: location.hash }; el.innerHTML = o.p;",
        "const o = { p: location.hash }; const { p } = o; el.innerHTML = p;",
        "const { p: x } = { p: location.hash }; el.innerHTML = x;",
        "const [x] = [location.hash]; el.innerHTML = x;",
        "let x; ({ p: x } = { p: location.hash }); el.innerHTML = x;",
        "const arr = []; arr.push(location.hash); el.innerHTML = arr[0];",
        "const arr = [location.hash]; el.innerHTML = arr.join('');",
        "const o = JSON.parse(location.hash); el.innerHTML = o.p;",
        "el.innerHTML = JSON.parse(location.hash).p;",
        "const o = { ...{ p: location.hash } }; el.innerHTML = o.p;",
        "const o = Object.assign({}, { p: location.hash }); el.innerHTML = o.p;",
        "const o = {}; Object.assign(o, { p: location.hash }); el.innerHTML = o.p;",
        "const o = { p: location.hash }; el.innerHTML = JSON.stringify(o);",
        "const o = { p: location.hash }; const copy = { ...o }; el.innerHTML = copy.p;",
        "const o = { p: location.hash }; const alias = o; el.innerHTML = alias.p;",
        "const s = new Set(); s.add(location.hash); el.innerHTML = [...s][0];",
        "const m = new Map(); m.set('k', location.hash); el.innerHTML = m.get('k');",
        "const arr = [location.hash]; arr.forEach(v => { el.innerHTML = v; });",
        "window.addEventListener('message', ({ data }) => { el.innerHTML = data; });",
        "const o = { nested: { p: location.hash } }; el.innerHTML = o.nested.p;",
    ] {
        assert!(!traced(js).is_empty(), "expected flow: {js}");
    }
}

#[test]
fn tech3_heap_precision_and_invalidation() {
    for js in [
        // Mixed object: recorded clean property stays clean.
        "const o = { p: location.hash, q: 'safe' }; el.innerHTML = o.q;",
        "const o = {}; o.p = location.hash; o.q = 'safe'; el.innerHTML = o.q;",
        // Sanitizer inside the container.
        "const o = { p: DOMPurify.sanitize(location.hash) }; el.innerHTML = o.p;",
        // Reassignment with a clean literal invalidates properties.
        "let o = { p: location.hash }; o = { p: 'safe' }; el.innerHTML = o.p;",
        "let o = { p: location.hash }; o = 'safe'; el.innerHTML = o.p;",
        // Overwriting the property with a clean value.
        "const o = { p: location.hash }; o.p = 'safe'; el.innerHTML = o.p;",
        // delete makes it read back undefined.
        "const o = { p: location.hash }; delete o.p; el.innerHTML = o.p;",
        // Destructuring a clean property / missing property of a literal.
        "const { q } = { p: location.hash, q: 'safe' }; el.innerHTML = q;",
        "const { missing } = { p: location.hash }; el.innerHTML = missing;",
        "const [a, b] = ['safe', location.hash]; el.innerHTML = a;",
        // Clean array element by specific index.
        "const arr = ['safe', location.hash]; el.innerHTML = arr[0];",
    ] {
        assert!(traced(js).is_empty(), "unexpected flow: {js}: {:?}", traced(js));
    }
    // Unrecorded property of a tainted container stays conservative.
    assert!(
        !traced("const o = JSON.parse(location.hash); el.innerHTML = o.whatever;").is_empty(),
        "unrecorded property of tainted container must stay tainted"
    );
}

// ---- TECH-7: sanitizers, contextual encoders, origin checks ----

#[test]
fn tech7_sanitizer_catalogue_cuts_flow() {
    for js in [
        "el.innerHTML = DOMPurify.sanitize(location.hash);",
        "el.innerHTML = createDOMPurify(window).sanitize(location.hash);",
        "el.innerHTML = sanitizeHtml(location.hash);",
        "el.innerHTML = xss(location.hash);",
        "el.innerHTML = filterXSS(location.hash);",
        "const clean = DOMPurify.sanitize(location.hash); el.innerHTML = clean;",
    ] {
        assert!(traced(js).is_empty(), "unexpected flow: {js}: {:?}", traced(js));
    }
    // A home-grown sanitize() is not recognised by name alone.
    for js in [
        "el.innerHTML = sanitize(location.hash);",
        "el.innerHTML = mySanitize(location.hash);",
        "el.innerHTML = cleanHtml(location.hash);",
    ] {
        assert!(!traced(js).is_empty(), "expected flow: {js}");
    }
}

#[test]
fn tech7_contextual_encoders_are_html_only() {
    for encoder in [
        "encodeURIComponent(location.hash)",
        "encodeURI(location.hash)",
        "escapeHtml(location.hash)",
        "_.escape(location.hash)",
        "he.encode(location.hash)",
        "Sanitizer.escapeHTML(location.hash)",
        "policy.createHTML(location.hash)",
        "btoa(location.hash)",
    ] {
        let html = format!("el.innerHTML = {encoder};");
        assert!(traced(&html).is_empty(), "unexpected HTML flow: {html}");
        let code = format!("eval({encoder});");
        assert!(!traced(&code).is_empty(), "expected code flow: {code}");
        let nav = format!("a.href = {encoder};");
        assert!(!traced(&nav).is_empty(), "expected navigation flow: {nav}");
    }
    // Decoding an encoded value restores the danger for HTML too.
    assert!(
        !traced("el.innerHTML = decodeURIComponent(encodeURIComponent(location.hash));")
            .is_empty(),
        "decoding must restore HTML danger"
    );
    // Encoded value stored then used in HTML stays safe; in eval it does not.
    assert!(
        traced("const v = encodeURIComponent(location.hash); el.innerHTML = v;").is_empty(),
        "encoded value in HTML sink"
    );
    assert!(
        !traced("const v = encodeURIComponent(location.hash); eval(v);").is_empty(),
        "encoded value in eval"
    );
    // Mixing encoded with raw taint is unsafe everywhere.
    assert!(
        !traced("el.innerHTML = encodeURIComponent(location.hash) + location.search;").is_empty(),
        "encoded mixed with raw taint"
    );
}

#[test]
fn tech7_origin_guard_strong_vs_weak() {
    // Strong guard with early return: no traced flow, receiver is Low.
    for js in [
        "window.addEventListener('message', e => { if (e.origin !== 'https://ok.example') return; el.innerHTML = e.data; });",
        "window.addEventListener('message', e => { if (!ALLOWED.includes(e.origin)) return; el.innerHTML = e.data; });",
        "window.addEventListener('message', function (e) { if (ALLOWED.indexOf(e.origin) === -1) return; el.innerHTML = e.data; });",
    ] {
        assert!(traced(js).is_empty(), "unexpected flow: {js}: {:?}", traced(js));
        let found = run(js);
        let f = found
            .iter()
            .find(|f| f.value.starts_with("postMessage receiver"))
            .expect("receiver finding");
        assert_eq!(f.confidence, Confidence::Low, "{js}");
    }
    // Weak checks: flow remains, receiver is Medium and labelled weak.
    for js in [
        "window.addEventListener('message', e => { if (!e.origin.startsWith('https://ok')) return; el.innerHTML = e.data; });",
        "window.addEventListener('message', e => { if (!e.origin.includes('ok')) return; el.innerHTML = e.data; });",
        "window.addEventListener('message', e => { if (!/ok/.test(e.origin)) return; el.innerHTML = e.data; });",
    ] {
        assert!(!traced(js).is_empty(), "expected flow: {js}");
        let found = run(js);
        let f = found
            .iter()
            .find(|f| f.value.starts_with("postMessage receiver"))
            .expect("receiver finding");
        assert_eq!(f.confidence, Confidence::Medium, "{js}");
        assert!(f.value.contains("weak origin check"), "{js}: {}", f.value);
    }
    // Strong comparison without an exit does not guard the sink.
    assert!(
        !traced(
            "window.addEventListener('message', e => { const ok = e.origin === 'https://ok.example'; el.innerHTML = e.data; });"
        )
        .is_empty(),
        "comparison without exit must not guard"
    );
    // Merely mentioning origin is not a check.
    let found = run(
        "window.addEventListener('message', e => { log(e.origin); el.innerHTML = e.data; });",
    );
    let f = found
        .iter()
        .find(|f| f.value.starts_with("postMessage receiver"))
        .expect("receiver finding");
    assert!(f.value.contains("no origin check"), "{}", f.value);
}

#[test]
fn tech7_regex_extraction_with_safe_pattern_is_html_safe() {
    for js in [
        "const re = /f(oo*)/; el.innerHTML = re.exec(location.hash);",
        "el.innerHTML = location.hash.match(/^[a-z0-9-]+$/);",
        "el.innerHTML = /^[a-z]+$/.exec(location.hash)[0];",
    ] {
        assert!(traced(js).is_empty(), "unexpected flow: {js}: {:?}", traced(js));
    }
    for js in [
        // Patterns that can match markup do not sanitise.
        "el.innerHTML = location.hash.match(/.*/);",
        "const re = /<[^>]+>/; el.innerHTML = re.exec(location.hash);",
        "el.innerHTML = location.hash.match(/\\S+/);",
        // Unknown pattern variable: no assumption.
        "el.innerHTML = pattern.exec(location.hash);",
        // HTML-safe extraction is still code-unsafe.
        "eval(/^[a-z]+$/.exec(location.hash)[0]);",
    ] {
        assert!(!traced(js).is_empty(), "expected flow: {js}");
    }
}

/// TECH-4: every callable shape resolves — object methods, dispatch
/// tables, class methods/constructors, member assignment, aliases,
/// param→return, async/await, IIFE, named message handler.
#[test]
fn tech4_callable_shapes_resolve() {
    for js in [
        // Object literal method, exact path.
        "const h = { render(x) { el.innerHTML = x; } }; h.render(location.hash);",
        "const h = { render: x => { el.innerHTML = x; } }; h['render'](location.hash);",
        // Dispatch table: computed key unions the methods.
        "const h = { a(x) { el.innerHTML = x; }, b(x) { log(x); } }; h[type](location.hash);",
        // Class method via instance (by-name) and static via class path.
        "class W { render(x) { el.innerHTML = x; } } const w = new W(); w.render(location.hash);",
        "class W { static render(x) { el.innerHTML = x; } } W.render(location.hash);",
        "class W { constructor(x) { el.innerHTML = x; } } new W(location.hash);",
        "class W { render(x) { el.innerHTML = x; } show(y) { this.render(y); } } const w = new W(); w.show(location.hash);",
        // Member assignment and exports object.
        "const h = {}; h.render = x => { el.innerHTML = x; }; h.render(location.hash);",
        "exports.render = x => { el.innerHTML = x; }; exports.render(location.hash);",
        // Aliases: direct, destructured, object alias dispatch.
        "const h = { render(x) { el.innerHTML = x; } }; const r = h.render; r(location.hash);",
        "const h = { render(x) { el.innerHTML = x; } }; const { render } = h; render(location.hash);",
        "const h = { a(x) { el.innerHTML = x; } }; const h2 = h; h2[type](location.hash);",
        // Param → return through arrow and method.
        "const wrap = x => '<b>' + x; el.innerHTML = wrap(location.hash);",
        "const h = { wrap(x) { return x.slice(1); } }; el.innerHTML = h.wrap(location.hash);",
        // Async: param→sink inside, source→return via await and then.
        "async function show(x) { el.innerHTML = x; } show(location.hash);",
        "async function get() { return location.hash; } async function main() { el.innerHTML = await get(); } main();",
        "async function get() { return location.hash; } get().then(v => { el.innerHTML = v; });",
        // IIFE with tainted argument.
        "((x) => { el.innerHTML = x; })(location.hash);",
        // Named message handler registration.
        "function onMsg(e) { el.innerHTML = e.data; } window.addEventListener('message', onMsg);",
        "const h = { onMsg(e) { el.innerHTML = e.data; } }; window.addEventListener('message', h.onMsg);",
        // Mutual recursion through summaries (bounded passes).
        "function a(x) { b(x); } function b(x) { el.innerHTML = x; } a(location.hash);",
        // Helper chain: arrow → object method → sink.
        "const h = { render(x) { el.innerHTML = x; } }; const show = x => h.render(x); show(location.hash);",
    ] {
        assert!(!traced(js).is_empty(), "{js}: {:?}", traced(js));
    }
}

/// TECH-4 negatives: shadowed names, sanitizer in callee, unknown
/// target, redefined callable, async promise sunk without await.
#[test]
fn tech4_callable_negatives_stay_clean() {
    for js in [
        // Parameter shadows the registry callable.
        "const show = x => { el.innerHTML = x; }; function run(show) { show(location.hash); }",
        "const h = { render(x) { el.innerHTML = x; } }; function run(h) { h.render(location.hash); }",
        // Sanitizer inside the callee cleans param→return and param→sink.
        "const clean = x => DOMPurify.sanitize(x); el.innerHTML = clean(location.hash);",
        "const h = { render(x) { el.innerHTML = DOMPurify.sanitize(x); } }; h.render(location.hash);",
        // Unknown dispatch owner / unknown method name.
        "other[type](location.hash);",
        "const w = make(); w.render(location.hash);",
        // Redefined / overwritten callable is excluded.
        "let show = x => { el.innerHTML = x; }; show = x => log(x); show(location.hash);",
        "const h = { render(x) { el.innerHTML = x; } }; h.render = x => log(x); h.render(location.hash);",
        // Async return sunk as a promise is not a string flow.
        "async function get() { return location.hash; } el.innerHTML = get();",
        // A different object's same-named safe method does not inherit
        // the dangerous one's summary through the exact path.
        "const a = { render(x) { el.innerHTML = x; } }; const b = { render(x) { log(x); } }; b.render(location.hash);",
    ] {
        assert!(traced(js).is_empty(), "{js}: {:?}", traced(js));
    }
}

/// TECH-4/11: dispatch union is marked ambiguous and scores below the
/// exact-path call.
#[test]
fn tech4_dispatch_union_scores_below_exact() {
    let exact = run("const h = { a(x) { el.innerHTML = x; }, b(x) { log(x); } }; h.a(location.hash);");
    let dispatch =
        run("const h = { a(x) { el.innerHTML = x; }, b(x) { log(x); } }; h[type](location.hash);");
    let score = |found: &[Finding]| {
        found
            .iter()
            .find(|f| f.value.starts_with("DOM XSS"))
            .and_then(|f| f.confidence_score)
            .expect("scored flow")
    };
    assert!(score(&dispatch) < score(&exact), "{dispatch:?} vs {exact:?}");
}

/// PR3 #72: every recognizable form-value shape seeds `form.value` at
/// Medium confidence (conditional tier: same-page form-to-innerHTML is
/// often self-XSS, the explicit origin lets triage downgrade).
#[test]
fn pr72_form_value_shapes_trace_as_medium() {
    for js in [
        "el.innerHTML = document.getElementById('name').value;",
        "el.innerHTML = document.querySelector('#name').value;",
        "el.innerHTML = document.querySelector('#name')?.value;",
        "el.innerHTML = document.querySelectorAll('input')[0].value;",
        "el.innerHTML = document.forms['myForm'].elements['input'].value;",
        "el.innerHTML = document.forms[0].elements[0].value;",
        "el.innerHTML = document.forms['myForm']['input'].value;",
        "el.innerHTML = document.forms.myForm.input.value;",
        "el.innerHTML = form.username.value;",
        "el.innerHTML = loginForm.username.value;",
        "el.innerHTML = form.elements.username.value;",
        "el.innerHTML = form.elements[0].value;",
        "form.addEventListener('submit', e => { el.innerHTML = e.target.value; });",
        "input.addEventListener('input', function (event) { el.innerHTML = event.target.value; });",
        "function onChange(event) { el.innerHTML = event.target.value; } input.addEventListener('change', onChange);",
        "input.onchange = e => { el.innerHTML = e.target.value; };",
        "el.innerHTML = new FormData(form).get('name');",
        "el.innerHTML = formData.get('name');",
        "const fd = new FormData(form); el.innerHTML = fd.get('name');",
        "el.innerHTML = $('#name').val();",
        "el.innerHTML = $nameInput.val();",
        "const v = document.getElementById('name').value; el.innerHTML = v;",
    ] {
        let found = run(js);
        let flow = found
            .iter()
            .find(|f| f.value.starts_with("DOM XSS: form.value"))
            .unwrap_or_else(|| panic!("{js}: {found:?}"));
        assert_eq!(flow.confidence, Confidence::Medium, "{js}");
    }
}

/// PR3 #72 acceptance negatives plus close-call heuristics: a generic
/// `.value`, an unregistered/wrong-event `event.target`, a jQuery setter,
/// a non-FormData `.get`, and shadowed globals must not seed.
#[test]
fn pr72_form_value_negatives_stay_clean() {
    for js in [
        // Acceptance: generic `.value` on an arbitrary object.
        "el.innerHTML = config.value;",
        "el.innerHTML = config.form.value;",
        "el.innerHTML = form.value;",
        // Acceptance: sanitized form value (DOMPurify, replace chain).
        "el.innerHTML = DOMPurify.sanitize(document.getElementById('name').value);",
        "el.innerHTML = document.getElementById('name').value.replace(/</g, '&lt;').replace(/>/g, '&gt;');",
        // Acceptance: form value to `textContent`.
        "el.textContent = document.getElementById('name').value;",
        // Acceptance: numeric coercion cannot carry markup.
        "el.innerHTML = parseInt(document.getElementById('age').value);",
        // `event.target.value` outside a submit/input/change handler.
        "function show(event) { el.innerHTML = event.target.value; }",
        "input.addEventListener('click', e => { el.innerHTML = e.target.value; });",
        // jQuery setter / non-jQuery `.val()`.
        "el.innerHTML = $('#name').val('preset');",
        "el.innerHTML = widget.val();",
        // `.get` on something that is not recognizably FormData.
        "el.innerHTML = data.get('name');",
        "el.innerHTML = new FormData(form).get();",
        // Tracked FormData binding invalidated by reassignment/shadowing.
        "let fd = new FormData(form); fd = new Map(); el.innerHTML = fd.get('name');",
        "const fd = new FormData(form); function show(fd) { el.innerHTML = fd.get('name'); }",
        // Shadowed `document` is not the DOM global.
        "function show(document) { el.innerHTML = document.getElementById('name').value; }",
        // A form-named object literal with a known-clean field is data,
        // not a form element (heap model verdict wins).
        "const form = { name: { value: 'preset' } }; el.innerHTML = form.name.value;",
        // Writing a value is not reading a source.
        "document.querySelector('#editor').value = draft;",
    ] {
        assert!(traced(js).is_empty(), "{js}: {:?}", traced(js));
    }
}

/// PR3 #72: the AST gate must not filter out form-value-only files.
#[test]
fn pr72_prefilter_admits_form_value_sources() {
    let extractor = DomSinkExtractor::new();
    for js in [
        "el.innerHTML = $('#name').val();",
        "form.addEventListener('submit', e => { el.innerHTML = e.target.value; });",
        "el.innerHTML = formData.get('name');",
        "el.innerHTML = loginForm.username.value;",
    ] {
        assert!(
            should_run_taint_ast(js, &extractor.message, &extractor.navigation_sink_hint),
            "{js}"
        );
    }
}

/// PR3 #72 adversarial: a FormData-named binding known to hold
/// something else must not seed by name alone; `this.<field>.value`
/// inside a form handler and a destructured `({target})` do seed; a
/// summarized reader keeps the `form.value` origin at Medium.
#[test]
fn pr72_adversarial_cases() {
    for js in [
        "const formData = new Map(); el.innerHTML = formData.get('name');",
        "let formData = new FormData(form); formData = new Map(); el.innerHTML = formData.get('name');",
    ] {
        assert!(traced(js).is_empty(), "{js}: {:?}", traced(js));
    }
    // An untracked `formData` parameter still seeds by name heuristic:
    // that is the documented trade-off of the shape.
    for js in [
        "form.onsubmit = function () { el.innerHTML = this.username.value; };",
        "input.addEventListener('input', ({ target }) => { el.innerHTML = target.value; });",
        "$('#login').on('submit', e => { el.innerHTML = e.target.value; });",
        "function read() { return document.getElementById('name').value; } el.innerHTML = read();",
        "el.innerHTML = document.getElementsByName('name')[0].value;",
        "el.innerHTML = new FormData(form).getAll('name');",
    ] {
        let found = run(js);
        let flow = found
            .iter()
            .find(|f| f.value.starts_with("DOM XSS: form.value"))
            .unwrap_or_else(|| panic!("{js}: {found:?}"));
        assert_eq!(flow.confidence, Confidence::Medium, "{js}");
    }
}

/// PR3 #73: intermediate DOM element bindings seed `form.value` at
/// Medium through `.value`, while the element itself is not tainted.
#[test]
fn pr73_element_bindings_trace_as_medium() {
    for js in [
        // Acceptance: element intermediate variables (the sak3y
        // form-preview shape).
        "const i = document.querySelector('input'); document.getElementById('preview').innerHTML = i.value;",
        "const i = document.getElementById('name'); el.innerHTML = i.value;",
        "let i; i = document.querySelector('input'); el.innerHTML = i.value;",
        "const i = document.querySelectorAll('input')[0]; el.innerHTML = i.value;",
        "const i = document.getElementsByName('name')[0]; el.innerHTML = i.value;",
        "const i = document.forms.myForm.username; el.innerHTML = i.value;",
        "const i = loginForm.username; el.innerHTML = i.value;",
        "const i = $('#name')[0]; el.innerHTML = i.value;",
        // Alias and closure capture keep the element identity.
        "const i = document.querySelector('input'); const j = i; el.innerHTML = j.value;",
        "const i = document.querySelector('input'); function show() { el.innerHTML = i.value; } show();",
        // Reassignment to another recognizable element stays tracked.
        "let i = document.querySelector('#a'); i = document.querySelector('#b'); el.innerHTML = i.value;",
        // Collection intermediates: index/item/named access and
        // iteration bindings.
        "const list = document.querySelectorAll('input'); el.innerHTML = list[0].value;",
        "const list = document.querySelectorAll('input'); el.innerHTML = list.item(0).value;",
        "const list = document.querySelectorAll('input'); const i = list[0]; el.innerHTML = i.value;",
        "const els = loginForm.elements; el.innerHTML = els.username.value;",
        "for (const i of document.querySelectorAll('input')) { el.innerHTML = i.value; }",
        "document.querySelectorAll('input').forEach(i => { el.innerHTML = i.value; });",
        "const [i] = document.querySelectorAll('input'); el.innerHTML = i.value;",
        // Form intermediates: field reads through the tracked form.
        "const f = document.forms.myForm; el.innerHTML = f.username.value;",
        "const f = loginForm; el.innerHTML = f.username.value;",
        // Event target bound to a variable inside a form handler.
        "input.addEventListener('input', e => { const i = e.target; el.innerHTML = i.value; });",
        // Destructured value read off a tracked element.
        "const i = document.querySelector('input'); const { value } = i; el.innerHTML = value;",
        "const { value } = document.querySelector('input'); el.innerHTML = value;",
        // Scoped lookup from a tracked element, active element.
        "const f = document.forms.myForm; const i = f.querySelector('input'); el.innerHTML = i.value;",
        "const i = document.activeElement; el.innerHTML = i.value;",
        // jQuery collection intermediate.
        "const inp = $('#name'); el.innerHTML = inp.val();",
        "const inp = $('#name'); el.innerHTML = inp[0].value;",
        // Conditional element choice.
        "const i = cond ? document.querySelector('#a') : document.querySelector('#b'); el.innerHTML = i.value;",
        // Acceptance: FormData intermediate (already #72, confirmed).
        "const fd = new FormData(form); el.innerHTML = fd.get('name');",
    ] {
        let found = run(js);
        let flow = found
            .iter()
            .find(|f| f.value.starts_with("DOM XSS: form.value"))
            .unwrap_or_else(|| panic!("{js}: {found:?}"));
        assert_eq!(flow.confidence, Confidence::Medium, "{js}");
    }
}

/// PR3 #73 acceptance negatives plus close calls: invalidation on
/// reassignment/shadowing, the element itself reaching a sink, and
/// unknown objects must not seed `form.value`.
#[test]
fn pr73_element_binding_negatives_stay_clean() {
    for js in [
        // Acceptance: binding reassigned to a literal before `.value`.
        "let i = document.querySelector('input'); i = 'preset'; el.innerHTML = i.value;",
        "let i = document.querySelector('input'); i = { value: 'preset' }; el.innerHTML = i.value;",
        "let i = document.querySelector('input'); i = config; el.innerHTML = i.value;",
        // Acceptance: shadowed binding in inner scope / parameter.
        "const i = document.querySelector('input'); function show(i) { el.innerHTML = i.value; }",
        "const i = document.querySelector('input'); function show() { const i = { value: 'x' }; el.innerHTML = i.value; }",
        "const i = document.querySelector('input'); try {} catch (i) { el.innerHTML = i.value; }",
        // Acceptance: the element itself is not a tainted string.
        "const i = document.querySelector('input'); el.innerHTML = i;",
        "const i = document.querySelector('input'); el.innerHTML = String(i);",
        "const i = document.querySelector('input'); i.innerHTML = draft;",
        // Unknown / data objects keep the generic `.value` verdict.
        "el.innerHTML = foo.value;",
        "const foo = { value: 'x' }; el.innerHTML = foo.value;",
        "const list = [{ value: 'x' }]; el.innerHTML = list[0].value;",
        // A created element's value is code-set, not user input.
        "const i = document.createElement('input'); el.innerHTML = i.value;",
        // Form/collection bindings themselves have no field value.
        "const f = document.forms.myForm; el.innerHTML = f.value;",
        "const list = document.querySelectorAll('input'); el.innerHTML = list.value;",
        // Destructuring overwrite invalidates the element binding.
        "let i = document.querySelector('input'); ({ i } = config); el.innerHTML = i.value;",
        // Sanitized / safe-sink / numeric uses of a tracked element.
        "const i = document.querySelector('input'); el.innerHTML = DOMPurify.sanitize(i.value);",
        "const i = document.querySelector('input'); el.textContent = i.value;",
        "const i = document.querySelector('input'); el.innerHTML = parseInt(i.value);",
        // Shadowed document does not produce an element binding.
        "function show(document) { const i = document.querySelector('input'); el.innerHTML = i.value; }",
    ] {
        assert!(traced(js).is_empty(), "{js}: {:?}", traced(js));
    }
}

/// PR3 #73 adversarial: scope leaks, heap interaction, alias
/// invalidation and strip-sanitizer precision.
#[test]
fn pr73_adversarial_cases() {
    for js in [
        // IIFE / iteration parameter element bindings.
        "(i => { el.innerHTML = i.value; })(document.querySelector('input'));",
        "for (const i of loginForm.elements) { el.innerHTML = i.value; }",
        "const list = document.querySelectorAll('input'); list.forEach(i => { el.innerHTML = i.value; });",
        // Deferred assignment through a conditional element choice.
        "let i; i = document.querySelector('#a') || document.querySelector('#b'); el.innerHTML = i.value;",
        // Destructured field / elements off a tracked form.
        "const f = document.forms.myForm; const { username } = f; el.innerHTML = username.value;",
        "const { elements } = loginForm; el.innerHTML = elements[0].value;",
        // Strip sanitizers covering both angle brackets are
        // html-safe like entity encoding (class, chain, allowlist).
        "const i = document.querySelector('input'); el.innerHTML = i.value.replace(/[<>&]/g, '');",
        "const i = document.querySelector('input'); el.innerHTML = i.value.replace(/</g, '').replace(/>/g, '');",
    ] {
        let found = run(js);
        if js.contains("replace") {
            assert!(traced(js).is_empty(), "{js}: {:?}", traced(js));
        } else {
            assert!(
                found
                    .iter()
                    .any(|f| f.value.starts_with("DOM XSS: form.value")),
                "{js}: {found:?}"
            );
        }
    }
    for js in [
        // Strip of only one bracket, and first-occurrence string
        // replace, leave live markup: still flows.
        "const i = document.querySelector('input'); el.innerHTML = i.value.replace(/</g, '');",
        "const i = document.querySelector('input'); el.innerHTML = i.value.replace('<', '&lt;').replace('>', '&gt;');",
        // Alias does not resurrect an invalidated binding, and
        // invalidating the alias does not kill the original.
        "let i = document.querySelector('input'); i = {}; const j = i; el.innerHTML = j.value;",
        // Element written then read back as data object property.
        "const o = { input: { value: 'preset' } }; el.innerHTML = o.input.value;",
        // Collection of data objects is not an element collection.
        "const list = [{ value: 'a' }, { value: 'b' }]; el.innerHTML = list[1].value;",
        "const list = [{ value: 'a' }]; list.forEach(i => { el.innerHTML = i.value; });",
        // for…of over data does not bind an element.
        "for (const i of [{ value: 'a' }]) { el.innerHTML = i.value; }",
        // Compound assignment kills the element identity.
        "let i = document.querySelector('input'); i += ''; el.innerHTML = i.value;",
        // A form-named data object known clean stays clean through
        // an alias (heap verdict + tombstone beat the name).
        "const loginForm = { username: { value: 'preset' } }; const f = loginForm; el.innerHTML = f.username.value;",
    ] {
        let flows = traced(js);
        if js.contains("replace") {
            assert!(!flows.is_empty(), "{js}: expected flow");
        } else {
            assert!(flows.is_empty(), "{js}: {flows:?}");
        }
    }
    // Invalidating an alias leaves the original tracked.
    let found = run(
        "const i = document.querySelector('input'); let j = i; j = {}; el.innerHTML = i.value;",
    );
    assert!(
        found
            .iter()
            .any(|f| f.value.starts_with("DOM XSS: form.value")),
        "{found:?}"
    );
}

/// PR3 #73: summarized helpers returning an element bind through
/// the call, including async helpers on `await`.
#[test]
fn pr73_helper_returning_element() {
    for js in [
        "function getInput() { return document.querySelector('input'); } const i = getInput(); el.innerHTML = i.value;",
        "const getInput = () => document.getElementById('name'); const i = getInput(); el.innerHTML = i.value;",
        "async function getInput() { return document.querySelector('input'); } const i = await getInput(); el.innerHTML = i.value;",
        "function getInputs() { return document.querySelectorAll('input'); } const list = getInputs(); el.innerHTML = list[0].value;",
    ] {
        let found = run(js);
        assert!(
            found
                .iter()
                .any(|f| f.value.starts_with("DOM XSS: form.value")),
            "{js}: {found:?}"
        );
    }
    for js in [
        // Helper returning data, and an un-awaited async helper
        // (a promise has no field value).
        "function getData() { return { value: 'preset' }; } const i = getData(); el.innerHTML = i.value;",
        "async function getInput() { return document.querySelector('input'); } const i = getInput(); el.innerHTML = i.value;",
        "function getInput() { if (cond) return document.querySelector('input'); return { value: 'x' }; } const i = getInput(); el.innerHTML = i.value;",
    ] {
        assert!(traced(js).is_empty(), "{js}: {:?}", traced(js));
    }
}

/// Attribute-context interpolation: encoding/stripping only `<`/`>`
/// is safe in element content, not inside a quoted attribute where
/// a live quote breaks out (pwnfunction da-wey shape).
#[test]
fn attr_context_downgrades_content_only_encoding() {
    for js in [
        "const wey = location.hash.replace(/[<>]/g, ''); el.innerHTML = `<input placeholder=\"${wey}\">`;",
        "const wey = location.hash.replace(/</g, '&lt;').replace(/>/g, '&gt;'); el.innerHTML = `<input placeholder=\"${wey}\">`;",
        "const wey = location.hash.replace(/[<>]/g, ''); el.innerHTML = '<input placeholder=\"' + wey + '\">';",
    ] {
        assert!(!traced(js).is_empty(), "{js}: expected flow");
    }
    for js in [
        // Quotes neutralised too: attribute-safe.
        "const wey = location.hash.replace(/[<>&\"']/g, ''); el.innerHTML = `<input placeholder=\"${wey}\">`;",
        // Content context: `<`/`>` strip is enough.
        "const wey = location.hash.replace(/[<>]/g, ''); el.innerHTML = `<p>${wey}</p>`;",
        "const wey = location.hash.replace(/[<>]/g, ''); el.innerHTML = wey;",
    ] {
        assert!(traced(js).is_empty(), "{js}: {:?}", traced(js));
    }
}
