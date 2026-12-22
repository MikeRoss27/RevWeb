// TECH-1..TECH-4 coverage tests, included from `../domsinks_tests.rs`
// into the same `mod tests` scope (helpers defined there).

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
        assert!(
            traced(js).is_empty(),
            "unexpected flow: {js}: {:?}",
            traced(js)
        );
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
        assert!(
            traced(js).is_empty(),
            "unexpected flow: {js}: {:?}",
            traced(js)
        );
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
        assert!(
            traced(js).is_empty(),
            "unexpected flow: {js}: {:?}",
            traced(js)
        );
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
        assert!(
            traced(js).is_empty(),
            "unexpected flow: {js}: {:?}",
            traced(js)
        );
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
        // No storage/global source seed; a shadowed-global parameter
        // of a never-called helper may still surface as the `Low`
        // unverified-caller tier (#76).
        assert!(
            traced_verified(js).is_empty(),
            "unexpected flow: {js}: {:?}",
            traced_verified(js)
        );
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
        assert!(
            traced(js).is_empty(),
            "unexpected flow: {js}: {:?}",
            traced(js)
        );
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
        assert!(
            traced(js).is_empty(),
            "unexpected flow: {js}: {:?}",
            traced(js)
        );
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
        assert!(
            traced(js).is_empty(),
            "unexpected flow: {js}: {:?}",
            traced(js)
        );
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
        assert!(
            traced(js).is_empty(),
            "unexpected flow: {js}: {:?}",
            traced(js)
        );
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
        !traced("el.innerHTML = decodeURIComponent(encodeURIComponent(location.hash));").is_empty(),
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
    let found =
        run("window.addEventListener('message', e => { log(e.origin); el.innerHTML = e.data; });");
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
        assert!(
            traced(js).is_empty(),
            "unexpected flow: {js}: {:?}",
            traced(js)
        );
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
    let exact =
        run("const h = { a(x) { el.innerHTML = x; }, b(x) { log(x); } }; h.a(location.hash);");
    let dispatch =
        run("const h = { a(x) { el.innerHTML = x; }, b(x) { log(x); } }; h[type](location.hash);");
    let score = |found: &[Finding]| {
        found
            .iter()
            .find(|f| f.value.starts_with("DOM XSS"))
            .and_then(|f| f.confidence_score)
            .expect("scored flow")
    };
    assert!(
        score(&dispatch) < score(&exact),
        "{dispatch:?} vs {exact:?}"
    );
}
