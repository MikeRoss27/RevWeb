//! DOM-element binding tracking (PR3 #73): which bindings hold a
//! form control / form / element collection / jQuery object, so a
//! `.value` read through an intermediate variable seeds `form.value`
//! while the element itself is never taint.

use super::super::ast::member_prop_name;
use super::{is_form_like_name, member_chain, ChainSegment, Taint, TaintVisitor};
use swc_core::ecma::ast::{AssignOp, BinaryOp, CallExpr, Callee, Expr, Lit, OptChainBase};

/// What a tracked DOM-element binding holds (PR3 #73). The element
/// itself is never taint — an element is not a tainted string — only
/// a `.value` read off a `Control` seeds `form.value`. `Form` and
/// collection bindings have no field value of their own; they matter
/// because field/index reads through them produce a `Control`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) enum ElemKind {
    /// A single element that may be a form control (`querySelector`
    /// result, a form field, `event.target`): `.value` seeds.
    Control,
    /// A form element (`document.forms.myForm`, a form-named
    /// binding): `<field>.value` seeds, bare `.value` does not.
    Form,
    /// `NodeList`/`HTMLCollection` (`querySelectorAll`,
    /// `form.elements`): `[i].value` / `.item(i).value` seeds.
    Collection,
    /// A jQuery object (`$(sel)`): `[0].value` and `.val()` seed.
    JQuery,
}

impl ElemKind {
    fn label(self) -> &'static str {
        match self {
            Self::Control => "element:control",
            Self::Form => "element:form",
            Self::Collection => "element:collection",
            Self::JQuery => "element:jquery",
        }
    }

    fn from_label(label: &str) -> Option<Self> {
        match label {
            "element:control" => Some(Self::Control),
            "element:form" => Some(Self::Form),
            "element:collection" => Some(Self::Collection),
            "element:jquery" => Some(Self::JQuery),
            _ => None,
        }
    }

    /// Kind of a value that may be either of two element kinds
    /// (ternary / logical choice). Mixed collection/control choices
    /// are not tracked: neither `.value` nor `[i].value` is sound
    /// for both arms.
    pub(in super::super) fn merge(a: Option<Self>, b: Option<Self>) -> Option<Self> {
        match (a, b) {
            (Some(x), Some(y)) if x == y => Some(x),
            (Some(Self::Collection), Some(Self::JQuery))
            | (Some(Self::JQuery), Some(Self::Collection)) => Some(Self::Collection),
            (Some(Self::Control), Some(Self::Form)) | (Some(Self::Form), Some(Self::Control)) => {
                Some(Self::Control)
            }
            _ => None,
        }
    }
}

/// Tracked state of one binding as a DOM element (PR3 #73).
#[derive(Clone, Copy, PartialEq, Eq)]
enum ElementState {
    /// Known to hold this element kind.
    Tracked(ElemKind),
    /// Known to hold something else (tombstone written on every
    /// declaration/assignment that is not an element shape), so an
    /// outer element binding cannot leak past a reassignment.
    KnownNot,
    /// No verdict: unbound, a parameter/import, or shadowed by a
    /// binding the tracker did not classify. Name heuristics
    /// (form-named binding, destructured handler target) may apply.
    Untracked,
}

/// `null` / `undefined` / `void …` literal-ish operand, for
/// `querySelector(…) || null`-style element choices.
pub(super) fn is_nullish(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => is_nullish(&p.expr),
        Expr::Lit(Lit::Null(_)) => true,
        Expr::Ident(id) => id.sym.as_ref() == "undefined",
        Expr::Unary(u) => u.op == swc_core::ecma::ast::UnaryOp::Void,
        _ => false,
    }
}

impl TaintVisitor {
    /// Remember whether `name` currently holds a DOM element and of
    /// what kind (PR3 #73; marker key in the scope map like the
    /// `FormData` binding, so lexical scoping, closure capture and
    /// shadowing behave exactly like variable taint). Every
    /// declaration/assignment writes a verdict: a tombstone `None`
    /// for a known non-element, so reassignment to a literal, a data
    /// object or an unknown value invalidates an outer element
    /// binding instead of leaking it.
    pub(in super::super) fn note_element_binding(&mut self, name: &str, expr: &Expr) {
        let kind = self.element_kind_of(expr);
        self.note_element_kind(name, kind);
    }

    /// Write an element verdict for `name` in the current scope.
    pub(in super::super) fn note_element_kind(&mut self, name: &str, kind: Option<ElemKind>) {
        let key = format!("{name}\0\u{1}element");
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(
                key,
                kind.map(|kind| Taint::from_origin(kind.label().to_owned())),
            );
        }
    }

    /// Tracked element state of a binding, resolved lexically: the
    /// innermost scope that either carries the marker or binds the
    /// name (parameter, catch binding, import) decides, so a
    /// shadowing parameter hides an outer element and a closure
    /// captures it when nothing shadows.
    fn element_binding_state(&self, name: &str) -> ElementState {
        let key = format!("{name}\0\u{1}element");
        for scope in self.scopes.iter().rev() {
            if let Some(state) = scope.get(&key) {
                return match state {
                    Some(taint) => ElemKind::from_label(&taint.origin)
                        .map_or(ElementState::KnownNot, ElementState::Tracked),
                    None => ElementState::KnownNot,
                };
            }
            if scope.contains_key(name) {
                return ElementState::Untracked;
            }
        }
        ElementState::Untracked
    }

    /// Element kind of an expression, if it recognizably produces a
    /// DOM element / form / element collection (PR3 #73). This is
    /// the single shape catalogue behind both #72's direct
    /// `….value` seeding and #73's intermediate bindings, so the two
    /// cannot drift apart. Deliberately excluded:
    /// `document.createElement(…)` (its value is code-set, not user
    /// input), generic member reads on unknown objects
    /// (`config.input`), and element properties that are not
    /// controls (`el.innerHTML`, `form.action`).
    pub(in super::super) fn element_kind_of(&self, expr: &Expr) -> Option<ElemKind> {
        self.element_kind_depth(expr, 0)
    }

    fn element_kind_depth(&self, expr: &Expr, depth: usize) -> Option<ElemKind> {
        if depth > 32 {
            return None;
        }
        match expr {
            Expr::Paren(p) => self.element_kind_depth(&p.expr, depth + 1),
            Expr::TsAs(ts) => self.element_kind_depth(&ts.expr, depth + 1),
            Expr::TsNonNull(ts) => self.element_kind_depth(&ts.expr, depth + 1),
            Expr::TsTypeAssertion(ts) => self.element_kind_depth(&ts.expr, depth + 1),
            Expr::TsSatisfies(ts) => self.element_kind_depth(&ts.expr, depth + 1),
            Expr::TsInstantiation(ts) => self.element_kind_depth(&ts.expr, depth + 1),
            Expr::TsConstAssertion(ts) => self.element_kind_depth(&ts.expr, depth + 1),
            Expr::Await(awaited) => {
                // `await getInput()` where the async summary returns
                // an element: the kind materialises on await, like
                // async return taint.
                if let Expr::Call(call) = &*awaited.arg {
                    if let Callee::Expr(callee) = &call.callee {
                        if let Some(function) = self.resolve_callable(callee) {
                            if function.is_async {
                                return function.returns_element;
                            }
                        }
                    }
                }
                self.element_kind_depth(&awaited.arg, depth + 1)
            }
            Expr::Ident(id) => {
                let name = id.sym.as_ref();
                match self.element_binding_state(name) {
                    ElementState::Tracked(kind) => Some(kind),
                    ElementState::KnownNot => None,
                    // Untracked binding: the #72 name heuristics —
                    // a destructured form-handler `({target})` is the
                    // control, a form-named binding is the form.
                    ElementState::Untracked => {
                        if self.form_event_param(name) == Some(true) {
                            Some(ElemKind::Control)
                        } else if is_form_like_name(name) {
                            Some(ElemKind::Form)
                        } else {
                            None
                        }
                    }
                }
            }
            Expr::Member(_) | Expr::OptChain(_) => self.member_element_kind(expr, depth),
            Expr::Call(call) => self.call_element_kind(call, depth),
            // Array of elements / spread of a collection:
            // `[el1, el2]`, `[...document.querySelectorAll('input')]`
            // behave as a collection. A mixed array with data
            // objects is not tracked.
            Expr::Array(array) => {
                if array.elems.is_empty() {
                    return None;
                }
                for elem in array.elems.iter().flatten() {
                    let kind = self.element_kind_depth(&elem.expr, depth + 1)?;
                    let ok = if elem.spread.is_some() {
                        matches!(
                            kind,
                            ElemKind::Collection | ElemKind::JQuery | ElemKind::Form
                        )
                    } else {
                        matches!(kind, ElemKind::Control | ElemKind::Form)
                    };
                    if !ok {
                        return None;
                    }
                }
                Some(ElemKind::Collection)
            }
            Expr::Cond(cond) => ElemKind::merge(
                self.element_kind_depth(&cond.cons, depth + 1),
                self.element_kind_depth(&cond.alt, depth + 1),
            ),
            Expr::Bin(bin)
                if matches!(
                    bin.op,
                    BinaryOp::LogicalOr | BinaryOp::LogicalAnd | BinaryOp::NullishCoalescing
                ) =>
            {
                let left = self.element_kind_depth(&bin.left, depth + 1);
                let right = self.element_kind_depth(&bin.right, depth + 1);
                match (left, right) {
                    (Some(kind), None) if is_nullish(&bin.right) => Some(kind),
                    (None, Some(kind)) if is_nullish(&bin.left) => Some(kind),
                    _ => ElemKind::merge(left, right),
                }
            }
            Expr::Seq(seq) => seq
                .exprs
                .last()
                .and_then(|last| self.element_kind_depth(last, depth + 1)),
            Expr::Assign(assign) if assign.op == AssignOp::Assign => {
                self.element_kind_depth(&assign.right, depth + 1)
            }
            _ => None,
        }
    }

    /// Element kind of a member chain (`list[0]`, `f.username`,
    /// `document.forms.myForm`, `el.parentElement`): resolve the
    /// root's kind, then fold each segment through
    /// [`Self::element_segment_kind`].
    fn member_element_kind(&self, expr: &Expr, depth: usize) -> Option<ElemKind> {
        let (root, segments) = member_chain(expr)?;
        let (mut kind, rest): (ElemKind, &[ChainSegment]) = match root {
            Expr::Ident(id) => {
                let name = id.sym.as_ref();
                if self.is_document_global(root) {
                    // `document.activeElement` is the focused
                    // control; `document.forms…` folds from a
                    // pseudo-collection of forms whose named/indexed
                    // access is the form itself.
                    if segments == [ChainSegment::Prop("activeElement".to_owned())] {
                        return Some(ElemKind::Control);
                    }
                    if segments.first() == Some(&ChainSegment::Prop("forms".to_owned()))
                        && segments.len() >= 2
                    {
                        // Consume the form selector (`forms.myForm`,
                        // `forms[0]`): what remains folds from the
                        // form itself. Bare `document.forms` is a
                        // collection of forms, not of controls, and
                        // is not tracked.
                        (ElemKind::Form, &segments[2..])
                    } else {
                        return None;
                    }
                } else if matches!(name, "window" | "self") && !self.is_bound(name) {
                    if segments.first() == Some(&ChainSegment::Prop("document".to_owned())) {
                        if segments[1..] == [ChainSegment::Prop("activeElement".to_owned())] {
                            return Some(ElemKind::Control);
                        }
                        if segments.get(1) == Some(&ChainSegment::Prop("forms".to_owned()))
                            && segments.len() >= 3
                        {
                            (ElemKind::Form, &segments[3..])
                        } else {
                            return None;
                        }
                    } else {
                        return None;
                    }
                } else if self.form_event_param(name) == Some(false) {
                    // `event.target` / `event.currentTarget` in a
                    // submit/input/change handler is the control/form.
                    match segments.first() {
                        Some(ChainSegment::Prop(prop))
                            if prop == "target" || prop == "currentTarget" =>
                        {
                            (ElemKind::Control, &segments[1..])
                        }
                        _ => return None,
                    }
                } else {
                    (self.element_kind_depth(root, depth + 1)?, &segments[..])
                }
            }
            Expr::This(_) => {
                if self
                    .fn_frames
                    .last()
                    .is_some_and(|frame| frame.is_form_handler)
                {
                    // `this` in a form handler is the form (or the
                    // control the listener was attached to).
                    (ElemKind::Form, &segments[..])
                } else if segments.first() == Some(&ChainSegment::Prop("form".to_owned())) {
                    (ElemKind::Form, &segments[1..])
                } else {
                    return None;
                }
            }
            // Chain rooted in a call/expression:
            // `document.querySelector('form').username`,
            // `list.item(0).parentElement`, `$(sel)[0].form`.
            other => (self.element_kind_depth(other, depth + 1)?, &segments[..]),
        };
        for segment in rest {
            kind = Self::element_segment_kind(kind, segment)?;
        }
        Some(kind)
    }

    /// Kind after one member segment on an element of `kind`, or
    /// `None` when the segment is not an element-producing read.
    pub(super) fn element_segment_kind(kind: ElemKind, segment: &ChainSegment) -> Option<ElemKind> {
        let prop = match segment {
            ChainSegment::Prop(prop) => Some(prop.as_str()),
            ChainSegment::Computed => None,
        };
        // Traversal reads available on any element.
        match prop {
            Some(
                "parentElement"
                | "firstElementChild"
                | "lastElementChild"
                | "nextElementSibling"
                | "previousElementSibling"
                | "offsetParent",
            ) if matches!(kind, ElemKind::Control | ElemKind::Form) => {
                return Some(ElemKind::Control);
            }
            Some("children" | "childNodes")
                if matches!(kind, ElemKind::Control | ElemKind::Form) =>
            {
                return Some(ElemKind::Collection);
            }
            _ => {}
        }
        match kind {
            ElemKind::Control => match prop {
                Some("form") => Some(ElemKind::Form),
                _ => None,
            },
            ElemKind::Form => match prop {
                Some("elements") => Some(ElemKind::Collection),
                // Form's own non-control properties and methods:
                // `form.action.value` is not a field read.
                Some(
                    "action" | "method" | "name" | "id" | "className" | "target" | "enctype"
                    | "encoding" | "acceptCharset" | "autocomplete" | "noValidate" | "rel"
                    | "length" | "submit" | "reset" | "requestSubmit" | "checkValidity"
                    | "reportValidity" | "dataset" | "style" | "classList" | "value",
                ) => None,
                // Named field access (`form.username`) or indexed
                // control access (`form[0]`).
                _ => Some(ElemKind::Control),
            },
            ElemKind::Collection => match prop {
                Some(
                    "length" | "item" | "namedItem" | "forEach" | "entries" | "keys" | "values"
                    | "value",
                ) => None,
                // Indexed (`list[0]`) or named (`els.username`)
                // control access.
                _ => Some(ElemKind::Control),
            },
            // `$(sel)[0]` is the wrapped element; named reads on
            // a jQuery object are not elements.
            ElemKind::JQuery => match prop {
                None => Some(ElemKind::Control),
                Some(_) => None,
            },
        }
    }

    /// Element kind produced by a call: DOM lookups, scoped lookups
    /// on a tracked element, collection `item`/`namedItem`, jQuery
    /// construction/traversal, `Array.from(collection)`.
    pub(super) fn call_element_kind(&self, call: &CallExpr, depth: usize) -> Option<ElemKind> {
        let Callee::Expr(callee) = &call.callee else {
            return None;
        };
        // Optional-chain callee: `list?.item(0)`, `el?.querySelector(…)`.
        if let Expr::OptChain(chain) = &**callee {
            if let OptChainBase::Member(m) = &*chain.base {
                let member_call = CallExpr {
                    span: call.span,
                    ctxt: call.ctxt,
                    callee: Callee::Expr(Box::new(Expr::Member(m.clone()))),
                    args: call.args.clone(),
                    type_args: call.type_args.clone(),
                };
                return self.call_element_kind(&member_call, depth + 1);
            }
            return None;
        }
        match &**callee {
            Expr::Ident(id) if matches!(id.sym.as_ref(), "$" | "jQuery") => Some(ElemKind::JQuery),
            Expr::Member(m) => {
                let prop = member_prop_name(m)?;
                if self.is_document_global(&m.obj) {
                    if call.args.is_empty() || call.args.iter().any(|a| a.spread.is_some()) {
                        return None;
                    }
                    return match prop.as_str() {
                        "getElementById" | "querySelector" => Some(ElemKind::Control),
                        "querySelectorAll"
                        | "getElementsByName"
                        | "getElementsByClassName"
                        | "getElementsByTagName" => Some(ElemKind::Collection),
                        _ => None,
                    };
                }
                if prop == "from"
                    && super::super::ast::member_path(&m.obj).as_deref() == Some("Array")
                    && !self.is_bound("Array")
                {
                    let arg = call.args.first().filter(|arg| arg.spread.is_none())?;
                    return match self.element_kind_depth(&arg.expr, depth + 1) {
                        Some(ElemKind::Collection | ElemKind::JQuery | ElemKind::Form) => {
                            Some(ElemKind::Collection)
                        }
                        _ => None,
                    };
                }
                match self.element_kind_depth(&m.obj, depth + 1)? {
                    ElemKind::Control | ElemKind::Form => match prop.as_str() {
                        "querySelector" => Some(ElemKind::Control),
                        "querySelectorAll"
                        | "getElementsByName"
                        | "getElementsByClassName"
                        | "getElementsByTagName" => Some(ElemKind::Collection),
                        _ => None,
                    },
                    ElemKind::Collection => match prop.as_str() {
                        "item" | "namedItem" if call.args.len() == 1 => Some(ElemKind::Control),
                        _ => None,
                    },
                    ElemKind::JQuery => match prop.as_str() {
                        // `.get(i)` unwraps to the element; `.get()`
                        // returns an array of them.
                        "get" if call.args.len() == 1 => Some(ElemKind::Control),
                        "get" if call.args.is_empty() => Some(ElemKind::Collection),
                        "eq" | "first" | "last" | "find" | "closest" | "parent" | "children"
                        | "siblings" | "next" | "prev" | "filter" | "not" | "has" => {
                            Some(ElemKind::JQuery)
                        }
                        _ => None,
                    },
                }
            }
            _ => None,
        }
        .or_else(|| {
            // Summarized helper returning an element:
            // `const i = getInput(); i.value` (#73). An async
            // helper returns a promise; its kind only materialises
            // on `await` / `.then`.
            let function = self.resolve_callable(callee)?;
            (!function.is_async)
                .then_some(function.returns_element)
                .flatten()
        })
    }
}
