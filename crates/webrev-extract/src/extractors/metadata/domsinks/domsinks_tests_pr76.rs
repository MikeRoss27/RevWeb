// PR3 #76 unverified-caller tier tests, included from
// `../domsinks_tests.rs` into the same `mod tests` scope.

fn unverified(js: &str) -> Vec<Finding> {
    run(js)
        .into_iter()
        .filter(|f| {
            f.value
                .starts_with("DOM XSS: function parameter (unverified caller)")
        })
        .collect()
}

/// PR3 #76: a top-level/exported function never called in-file whose
/// parameter reaches a sink is a `Low` unverified-caller candidate,
/// with the exact origin label the benchmark harness splits on.
#[test]
fn pr76_unverified_caller_traces_as_low() {
    for js in [
        // The six lowercase props FN shapes from #74.
        "function uc8(props) { document.querySelector('#comments').innerHTML = props.comment || ''; }",
        "function up8(props) { document.querySelector('#card').innerHTML = props.name || ''; }",
        "function tf8(props) { document.querySelector('#tags').innerHTML = props.tag || ''; }",
        "function up_a(props) { document.write('<div class=card>' + props.name + '</div>'); }",
        "function up_b(props) { $('#card').html('<h2>' + props.name + '</h2>'); }",
        "function up_c(props) { document.querySelector('#card').insertAdjacentHTML('beforeend', '<span>' + props.bio + '</span>'); }",
        // Plain parameter, every top-level binding form.
        "function render(data) { el.innerHTML = data.body; }",
        "const render = (data) => { el.innerHTML = data.body; };",
        "let render = function (data) { el.innerHTML = data.body; };",
        "var render = (data) => { el.innerHTML = data; };",
        "render = function (data) { el.innerHTML = data; };",
        "export function render(data) { el.innerHTML = data.body; }",
        "export const render = (data) => { el.innerHTML = data.body; };",
        "function render(data) { el.innerHTML = data.body; } export { render };",
        "function render(data) { el.innerHTML = data.body; } export { render as show };",
        "export default function (data) { el.innerHTML = data.body; }",
        "export default (data) => { el.innerHTML = data.body; };",
        "exports.render = function (data) { el.innerHTML = data.body; };",
        "exports.render = (data) => { el.innerHTML = data.body; };",
        "module.exports = function (data) { el.innerHTML = data.body; };",
        "module.exports.render = (data) => { el.innerHTML = data.body; };",
        "window.render = function (data) { el.innerHTML = data.body; };",
        "function render(data) { el.innerHTML = data.body; } module.exports = { render };",
        "module.exports = { render: (data) => { el.innerHTML = data.body; } };",
        "function render(data) { el.innerHTML = data.body; } export default { render };",
        // Destructured, renamed, defaulted and rest parameters.
        "function render({ body }) { el.innerHTML = body; }",
        "function render({ body: html }) { el.innerHTML = html; }",
        "function render(data = {}) { el.innerHTML = data.body; }",
        "function render(...parts) { el.innerHTML = parts[0]; }",
        "function render(el2, html) { el2.innerHTML = html; }",
        // Parameter laundered through locals, helpers and closures.
        "function render(data) { const html = '<p>' + data.body + '</p>'; el.innerHTML = html; }",
        "function wrap(x) { return '<p>' + x + '</p>'; } function render(data) { el.innerHTML = wrap(data.body); }",
        "function sinkIt(html) { el.innerHTML = html; } function render(data) { sinkIt(data.body); }",
        "function render(data) { items.forEach(() => { el.innerHTML = data.body; }); }",
        // Code and navigation sinks are candidates too, at Low.
        "function run(code) { eval(code); }",
        "function go(url) { location.href = url; }",
        "async function render(data) { el.innerHTML = data.body; }",
        // Recursion inside its own body is not an in-file caller.
        "function render(data) { el.innerHTML = data.body; if (data.more) render(data.more); }",
        // A same-named property/method elsewhere is not a reference.
        "function render(data) { el.innerHTML = data.body; } const view = { render: 'preset' }; el.textContent = view.render;",
    ] {
        let found = unverified(js);
        assert!(!found.is_empty(), "{js}: {:?}", run(js));
        assert!(
            found.iter().all(|f| f.confidence == Confidence::Low),
            "{js}: {found:?}"
        );
        // The unverified tier never masquerades as a verified flow.
        assert!(traced_verified(js).is_empty(), "{js}: {:?}", traced(js));
    }
}

/// PR3 #76 hard negatives: called/referenced in-file (even with
/// literals, even when exported), sanitized or overwritten
/// parameters, nested/callback/method shapes, module-private dead
/// code and redefined bindings stay out of the tier.
#[test]
fn pr76_unverified_caller_negatives_stay_clean() {
    for js in [
        // Called in-file with literals only: no unverified tier,
        // and #75's verified summary reports nothing either.
        "function render(data) { el.innerHTML = data.body; } render({ body: 'preset' });",
        "const render = (data) => { el.innerHTML = data.body; }; render('preset');",
        "exports.render = function (data) { el.innerHTML = data.body; }; exports.render('preset');",
        // Exported but also called in-file.
        "export function render(data) { el.innerHTML = data.body; } render({ body: 'preset' });",
        "function render(data) { el.innerHTML = data.body; } export { render }; render({ body: 'preset' });",
        // Referenced as a callback / alias / value in-file.
        "function render(data) { el.innerHTML = data.body; } button.addEventListener('click', render);",
        "function render(data) { el.innerHTML = data.body; } const show = render;",
        "function render(data) { el.innerHTML = data.body; } const views = { render };",
        "const render = (data) => { el.innerHTML = data.body; }; items.forEach(render);",
        // Sanitized / encoded / overwritten / numeric parameter.
        "function render(data) { el.innerHTML = DOMPurify.sanitize(data.body); }",
        "function render(data) { el.innerHTML = data.body.replace(/</g, '&lt;').replace(/>/g, '&gt;'); }",
        "function render(data) { el.innerHTML = encodeURIComponent(data.body); }",
        "function render(data) { data = { body: 'preset' }; el.innerHTML = data.body; }",
        "function render({ body }) { body = 'preset'; el.innerHTML = body; }",
        "function render(data) { data.body = 'preset'; el.innerHTML = data.body; }",
        "function render(count) { el.innerHTML = parseInt(count); }",
        "function render(data) { el.textContent = data.body; }",
        // Nested function, callback literal, IIFE: caller is in-file.
        "function outer() { function render(data) { el.innerHTML = data.body; } }",
        "items.forEach((data) => { el.innerHTML = data.body; });",
        "button.addEventListener('click', function (event) { el.innerHTML = event.target.value; });",
        "(function (data) { el.innerHTML = data.body; })({ body: 'preset' });",
        "const view = { render(data) { el.innerHTML = data.body; } };",
        "class View { render(data) { el.innerHTML = data.body; } }",
        "class View { get html() { el.innerHTML = this.data; } }",
        "function* render(data) { el.innerHTML = data.body; }",
        // Module-private dead code: ESM/CJS file, not exported.
        "import { helper } from './helper.js'; function render(data) { el.innerHTML = data.body; }",
        "export const other = 1; function render(data) { el.innerHTML = data.body; }",
        "exports.other = 1; function render(data) { el.innerHTML = data.body; }",
        "module.exports = {}; function render(data) { el.innerHTML = data.body; }",
        "module.exports = { other: 1 }; function render(data) { el.innerHTML = data.body; }",
        // Redefined / reassigned / deleted binding.
        "function render(data) { el.innerHTML = data.body; } function render(data) { el.textContent = data.body; }",
        "let render = (data) => { el.innerHTML = data.body; }; render = (data) => { el.textContent = data.body; };",
        "exports.render = function (data) { el.innerHTML = data.body; }; exports.render = function () {};",
        "window.render = function (data) { el.innerHTML = data.body; }; delete window.render;",
        // Shadowed parameter inside the candidate body.
        "function render(data) { function show(data) { el.innerHTML = data.body; } }",
        "function render(data) { const show = (data) => { el.innerHTML = data.body; }; }",
        "function render(data) { const data2 = data; function show() { const data = { body: 'x' }; el.innerHTML = data.body; } }",
        // Mutual recursion is called in-file on both sides.
        "function a(data) { el.innerHTML = data.body; b(data); } function b(data) { a(data); }",
    ] {
        assert!(unverified(js).is_empty(), "{js}: {:?}", run(js));
        assert!(traced_verified(js).is_empty(), "{js}: {:?}", traced(js));
    }
}

/// PR3 #76 interaction with verified flows: a tainted in-file call
/// is the verified summary flow only (no double unverified report),
/// a component's props keep the stronger `component.prop` label,
/// and merging an unverified value with a verified source labels
/// the verified origin.
#[test]
fn pr76_unverified_never_pooled_with_verified() {
    let found = run(
        "function render(data) { el.innerHTML = data.body; } render({ body: location.hash });",
    );
    assert!(
        found
            .iter()
            .any(|f| f.value.starts_with("DOM XSS: location.hash")),
        "{found:?}"
    );
    assert!(
        !found
            .iter()
            .any(|f| f.value.contains("unverified caller")),
        "{found:?}"
    );

    // Capitalized component: Medium component.prop, no Low duplicate
    // for the same parameter.
    let found = run("function Card(props) { el.innerHTML = props.title; }");
    assert!(
        found
            .iter()
            .any(|f| f.value.starts_with("DOM XSS: component.prop")
                && f.confidence == Confidence::Medium),
        "{found:?}"
    );
    assert!(
        !found
            .iter()
            .any(|f| f.value.contains("unverified caller")),
        "{found:?}"
    );

    // Unverified parameter merged with a verified source: the
    // verified label and tier win, in either operand order.
    for js in [
        "function render(data) { el.innerHTML = data.body + location.hash; }",
        "function render(data) { el.innerHTML = location.hash + data.body; }",
        "function render(data) { el.innerHTML = data.body || document.cookie; }",
    ] {
        let found = run(js);
        assert!(
            found.iter().any(|f| f.value.starts_with("DOM XSS:")
                && !f.value.contains("unverified caller")
                && f.confidence == Confidence::Medium),
            "{js}: {found:?}"
        );
        assert!(
            !found
                .iter()
                .any(|f| f.value.contains("unverified caller")),
            "{js}: {found:?}"
        );
    }

    // A verified source-to-sink flow inside the candidate body is
    // reported alongside, at its own confidence.
    let found = run(
        "function render(data) { el.innerHTML = data.body; el.innerHTML = location.hash; }",
    );
    assert!(
        found
            .iter()
            .any(|f| f.value.contains("unverified caller") && f.confidence == Confidence::Low),
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .any(|f| f.value.starts_with("DOM XSS: location.hash")),
        "{found:?}"
    );
}

/// PR3 #76: the AST gate must not filter out a parameter-only file
/// (no modeled source word anywhere).
#[test]
fn pr76_prefilter_admits_unverified_caller() {
    let extractor = DomSinkExtractor::new();
    for js in [
        "function render(data) { $('#card').html(data.body); }",
        "const render = (data) => { $('#card').html(data.body); };",
    ] {
        assert!(
            should_run_taint_ast(js, &extractor.message, &extractor.navigation_sink_hint),
            "{js}"
        );
        assert!(!unverified(js).is_empty(), "{js}: {:?}", run(js));
    }
}
