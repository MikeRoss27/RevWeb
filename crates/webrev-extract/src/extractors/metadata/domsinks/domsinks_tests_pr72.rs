// PR3 #72 form-value tests, included from `../domsinks_tests.rs`
// into the same `mod tests` scope (helpers defined there).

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
        // No `form.value` seed; a never-called top-level helper may
        // still surface as the `Low` unverified-caller tier (#76).
        assert!(
            traced_verified(js).is_empty(),
            "{js}: {:?}",
            traced_verified(js)
        );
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
