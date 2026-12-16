// PR3 #74 component-props tests, included from `../domsinks_tests.rs`
// into the same `mod tests` scope (helpers defined there).

/// PR3 #74: JSX-gated component props seed `component.prop` at Medium
/// (conditional tier: the caller may or may not feed the prop from a
/// real source, so the flow is a candidate, not a verified flow).
#[test]
fn pr74_component_props_trace_as_medium() {
    for js in [
        // Acceptance: props member on a capitalized component.
        "function Card(props) { el.innerHTML = props.title; }",
        "const Card = (props) => { el.innerHTML = props.title; };",
        "const Card = function (props) { el.innerHTML = props.title; };",
        // Nested / computed / optional prop reads.
        "function Card(props) { el.innerHTML = props.user.bio; }",
        "function Card(props) { el.innerHTML = props['title']; }",
        "function Card(props) { el.innerHTML = props?.title; }",
        // Acceptance: destructured props, renamed and defaulted.
        "function Card({ title }) { el.innerHTML = title; return <div>{title}</div>; }",
        "function Card({ title }) { return <div dangerouslySetInnerHTML={{ __html: title }} />; }",
        "function Card({ html: content }) { el.innerHTML = content; return <div />; }",
        "function Card({ title = 'untitled' }) { el.innerHTML = title; return <div />; }",
        "const Card = ({ title }) => { el.innerHTML = title; return <div />; };",
        // Destructured in the body, rest copy, alias.
        "function Card(props) { const { title } = props; el.innerHTML = title; }",
        "function Card(props) { const { title: heading } = props; el.innerHTML = heading; }",
        "function Card(props) { const rest = { ...props }; el.innerHTML = rest.title; }",
        "function Card(props) { const p = props; el.innerHTML = p.title; }",
        // JSX returned gates a lowercase function as a component.
        "function card(props) { el.innerHTML = props.title; return <div>{props.title}</div>; }",
        "const card = (props) => <div dangerouslySetInnerHTML={{ __html: props.title }} />;",
        "function card({ title }) { el.innerHTML = title; return cond ? <div>{title}</div> : <span />; }",
        "function card(props) { const view = <div />; el.innerHTML = props.title; return view; }",
        "export default function (props) { el.innerHTML = props.title; return <div />; }",
        // React wrappers and createElement returns are component shapes.
        "const Card = React.memo((props) => { el.innerHTML = props.title; });",
        "const Card = memo(function Card(props) { el.innerHTML = props.title; });",
        "const Input = forwardRef((props, ref) => { el.innerHTML = props.title; });",
        "function card(props) { el.innerHTML = props.title; return React.createElement('div'); }",
        // Acceptance: this.props in a component class.
        "class Card extends React.Component { render() { el.innerHTML = this.props.title; return null; } }",
        "class Card extends Component { render() { const { title } = this.props; el.innerHTML = title; } }",
        "class Card extends PureComponent { componentDidMount() { el.innerHTML = this.props.title; } }",
        // Class with a JSX-returning render, no React base class.
        "class Card { render() { el.innerHTML = this.props.title; return <div />; } }",
        // Arrow class property captures the component `this`.
        "class Card extends Component { show = () => { el.innerHTML = this.props.title; }; }",
        // Nested callback captures the component props binding.
        "function Card(props) { items.forEach(() => { el.innerHTML = props.title; }); }",
        "class Card extends Component { render() { items.forEach(() => { el.innerHTML = this.props.title; }); } }",
        // Object-literal component under a capitalized key.
        "const views = { Card(props) { el.innerHTML = props.title; } };",
        "exports.Card = (props) => { el.innerHTML = props.title; };",
    ] {
        let found = run(js);
        let flow = found
            .iter()
            .find(|f| f.value.starts_with("DOM XSS: component.prop"))
            .unwrap_or_else(|| panic!("{js}: {found:?}"));
        assert_eq!(flow.confidence, Confidence::Medium, "{js}");
    }
}

/// PR3 #74 acceptance negatives plus close calls: a plain utility's
/// `props` parameter, overwritten/sanitized props, shadowing and
/// local objects named `props` must not seed.
#[test]
fn pr74_component_prop_negatives_stay_clean() {
    for js in [
        // Acceptance: non-JSX lowercase utility with a props parameter.
        "function formatCard(props) { el.innerHTML = props.title; }",
        "const formatCard = (props) => { el.innerHTML = props.title; };",
        "function formatCard({ title }) { el.innerHTML = title; }",
        // Renamed first parameter is not seeded (conservative: the
        // issue seeds `props.*`, and `p` carries no React signal).
        "function Card(p) { el.innerHTML = p.title; return <div />; }",
        // Acceptance: prop overwritten with a literal before the sink.
        "function Card(props) { props.title = 'preset'; el.innerHTML = props.title; }",
        "function Card({ title }) { title = 'preset'; el.innerHTML = title; return <div />; }",
        "function Card(props) { props = { title: 'preset' }; el.innerHTML = props.title; }",
        "function Card(props) { const { title } = { title: 'preset' }; el.innerHTML = title; }",
        // Acceptance: sanitized prop.
        "function Card(props) { el.innerHTML = DOMPurify.sanitize(props.title); }",
        "function Card(props) { el.innerHTML = props.title.replace(/</g, '&lt;').replace(/>/g, '&gt;'); }",
        "function Card(props) { el.innerHTML = encodeURIComponent(props.title); }",
        // Safe sink / numeric coercion.
        "function Card(props) { el.textContent = props.title; }",
        "function Card(props) { el.innerHTML = parseInt(props.count); }",
        // Shadowed by an inner parameter / local binding.
        "function Card(props) { function show(props) { el.innerHTML = props.title; } }",
        "function Card(props) { items.forEach(props => { el.innerHTML = props.title; }); }",
        "function Card(props) { const props2 = props; function show() { const props = { title: 'x' }; el.innerHTML = props.title; } }",
        // A local object named props is data, not a component input.
        "function show() { const props = { title: 'preset' }; el.innerHTML = props.title; }",
        "const props = { title: 'preset' }; el.innerHTML = props.title;",
        // this.props outside a component class.
        "class Store { render() { el.innerHTML = this.props.title; } }",
        "const store = { render() { el.innerHTML = this.props.title; } };",
        "function show() { el.innerHTML = this.props.title; }",
        // A nested plain function does not inherit the component this.
        "class Card extends Component { render() { function show() { el.innerHTML = this.props.title; } } }",
    ] {
        // No `component.prop` seed; a never-called top-level utility
        // may still surface as the `Low` unverified-caller tier (#76).
        assert!(
            traced_verified(js).is_empty(),
            "{js}: {:?}",
            traced_verified(js)
        );
    }
}

/// PR3 #74: the AST gate must not filter out component-prop-only files.
#[test]
fn pr74_prefilter_admits_component_props() {
    let extractor = DomSinkExtractor::new();
    for js in [
        "function Card(props) { el.innerHTML = props.title; }",
        "function Card({ title }) { return <div dangerouslySetInnerHTML={{ __html: title }} />; }",
        "class Card extends Component { render() { el.innerHTML = this.props.title; } }",
    ] {
        assert!(
            should_run_taint_ast(js, &extractor.message, &extractor.navigation_sink_hint),
            "{js}"
        );
    }
}

/// PR3 #74 adversarial: wrapper/HOC shapes seed, statics and
/// overwritten/deleted props do not, and the capitalized-name gate
/// is a documented candidate trade-off (a `PascalCase` factory with a
/// `props` parameter is indistinguishable from a component).
#[test]
fn pr74_adversarial_cases() {
    for js in [
        "const card = memo((props) => { el.innerHTML = props.title; });",
        "export default memo((props) => { el.innerHTML = props.title; });",
        "function withAuth(Wrapped) { return (props) => { el.innerHTML = props.title; return <div />; }; }",
        "const Card = cond ? (props) => { el.innerHTML = props.title; } : (props) => { el.innerHTML = props.bio; };",
        "function Card({ user: { bio } }) { el.innerHTML = bio; return <div />; }",
        "function Card({ title, ...rest }) { el.innerHTML = rest.bio; return <div />; }",
        "function Card(props) { el.innerHTML = props.children; }",
        "function MakeWidget(props) { el.innerHTML = props.title; }",
        "class Card extends React.PureComponent { render() { el.innerHTML = this.props.title; } }",
        "class Card extends Component { constructor(props) { super(props); el.innerHTML = props.title; } }",
        "class Card extends Component { constructor(props) { super(props); el.innerHTML = this.props.title; } }",
        "function Card(props) { props.title += '!'; el.innerHTML = props.title; }",
        "const Card = function card(props) { el.innerHTML = props.title; };",
    ] {
        let found = run(js);
        assert!(
            found
                .iter()
                .any(|f| f.value.starts_with("DOM XSS: component.prop")),
            "{js}: {found:?}"
        );
    }
    for js in [
        // Statics see the class, not a component instance.
        "class Card extends Component { static show() { el.innerHTML = this.props.title; } }",
        // Deleted / destructuring-overwritten props read back clean.
        "function Card(props) { delete props.title; el.innerHTML = props.title; }",
        "function Card({ title }) { ({ title } = { title: 'preset' }); el.innerHTML = title; return <div />; }",
        // A lowercase helper inside a component that shadows props
        // with its own parameter does not inherit the seed.
        "function Card(props) { const show = (props) => { el.innerHTML = props.title; }; }",
        // A local memoizer / DOM factory is not a React component.
        "const card = utils.memo((props) => { el.innerHTML = props.title; });",
        "function card(props) { el.innerHTML = props.title; return document.createElement('div'); }",
    ] {
        // No `component.prop` seed; the never-called top-level
        // helper may still surface as `Low` unverified-caller (#76).
        assert!(
            traced_verified(js).is_empty(),
            "{js}: {:?}",
            traced_verified(js)
        );
    }
    // Called with a verified source, the caller origin is traced too
    // (summary param->sink), alongside the candidate label.
    let found = run(
        "function Card(props) { el.innerHTML = props.title; } Card({ title: location.hash });",
    );
    assert!(
        found
            .iter()
            .any(|f| f.value.starts_with("DOM XSS: component.prop")),
        "{found:?}"
    );
}
