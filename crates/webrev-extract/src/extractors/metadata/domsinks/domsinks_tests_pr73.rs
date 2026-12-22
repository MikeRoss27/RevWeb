// PR3 #73 element-binding tests, included from `../domsinks_tests.rs`
// into the same `mod tests` scope (helpers defined there).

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
        // No `form.value` seed; a never-called top-level helper may
        // still surface as the `Low` unverified-caller tier (#76).
        assert!(
            traced_verified(js).is_empty(),
            "{js}: {:?}",
            traced_verified(js)
        );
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
