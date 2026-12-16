//! Expression taint classification: the flow rules that decide whether
//! an expression carries attacker-controlled text.

use super::super::ast::{member_expr_path, member_prop_name};
use super::super::sources::{known_source, Tier};
use super::origin::regex_literal_source;
use super::{
    is_form_like_name, literal_prefix, member_chain, nav_prefix_is_fixed, ChainSegment, Taint,
    TaintVisitor, FORM_VALUE_ORIGIN,
};
use swc_core::ecma::ast::{
    AssignExpr, AssignOp, AssignTarget, BinaryOp, CallExpr, Callee, Expr, MemberExpr, OptChainBase,
    SimpleAssignTarget,
};

impl TaintVisitor {
    /// Classify an expression's taint, following the three flow rules.
    /// Recursion is depth-bounded: past [`crate::js_parse::MAX_AST_DEPTH`]
    /// the expression is treated as untainted rather than risking the
    /// stack (the lexical estimate in `js_parse` should already have
    /// refused such a file; this is defence in depth).
    pub(in super::super) fn classify(&self, expr: &Expr) -> Option<Taint> {
        self.classify_depth(expr, 0)
    }

    #[allow(clippy::too_many_lines)] // exhaustive expression-form match
    pub(super) fn classify_depth(&self, expr: &Expr, depth: usize) -> Option<Taint> {
        if depth > crate::js_parse::MAX_AST_DEPTH {
            return None;
        }
        match expr {
            Expr::Paren(p) => self.classify_depth(&p.expr, depth + 1),
            Expr::TsAs(ts) => self.classify_depth(&ts.expr, depth + 1),
            Expr::TsNonNull(ts) => self.classify_depth(&ts.expr, depth + 1),
            Expr::TsTypeAssertion(ts) => self.classify_depth(&ts.expr, depth + 1),
            Expr::TsSatisfies(ts) => self.classify_depth(&ts.expr, depth + 1),
            Expr::TsInstantiation(ts) => self.classify_depth(&ts.expr, depth + 1),
            Expr::TsConstAssertion(ts) => self.classify_depth(&ts.expr, depth + 1),
            Expr::Ident(id) => {
                let name = id.sym.as_ref();
                if let Some(taint) = self.lookup_container(name) {
                    Some(taint)
                } else if !self.is_bound(name) {
                    // Bare globals that are sources themselves: `location`,
                    // `localStorage`, `sessionStorage` (so a later
                    // `.getItem(...)` / property read stays tainted).
                    known_source(name).map(|(label, tier)| Taint::direct(label, tier))
                } else {
                    None
                }
            }
            Expr::Member(m) => self.classify_member(m, depth + 1),
            // `a?.b`, `a?.b?.()`: optional chaining does not cleanse.
            Expr::OptChain(chain) => match &*chain.base {
                OptChainBase::Member(m) => self.classify_member(m, depth + 1),
                OptChainBase::Call(call) => {
                    let call = CallExpr {
                        span: call.span,
                        ctxt: call.ctxt,
                        callee: Callee::Expr(call.callee.clone()),
                        args: call.args.clone(),
                        type_args: call.type_args.clone(),
                    };
                    self.classify_call(&call, depth + 1)
                }
            },
            Expr::Call(call) => self.classify_call(call, depth + 1),
            Expr::New(new_expr) => self.classify_new(new_expr, depth + 1),
            // `+` concatenation and the `||`/`??`/`&&` fallback idioms
            // (`param || "default"`, `param ?? "default"`) all may evaluate
            // to either operand, so a tainted operand on either side taints
            // the whole expression. Every other binary operator produces a
            // number or boolean (`tainted - 1`, `tainted === x`,
            // `tainted instanceof y`, bitwise ops), which cannot carry
            // markup or code into a sink.
            Expr::Bin(bin)
                if matches!(
                    bin.op,
                    BinaryOp::Add
                        | BinaryOp::LogicalOr
                        | BinaryOp::LogicalAnd
                        | BinaryOp::NullishCoalescing
                ) =>
            {
                let merged = Taint::union_opt(
                    self.classify_depth(&bin.left, depth + 1),
                    self.classify_depth(&bin.right, depth + 1),
                );
                match merged {
                    // `'/redirect?to=' + tainted`: literal prefix fixes
                    // the scheme/path, so navigation cannot be hijacked
                    // into `javascript:` (HTML sinks still see the taint).
                    Some(taint)
                        if bin.op == BinaryOp::Add
                            && literal_prefix(&bin.left)
                                .is_some_and(|prefix| nav_prefix_is_fixed(&prefix)) =>
                    {
                        Some(Taint {
                            nav_safe: true,
                            ..taint
                        })
                    }
                    other => other,
                }
            }
            Expr::Tpl(tpl) => tpl
                .exprs
                .iter()
                .filter_map(|e| self.classify_depth(e, depth + 1))
                .reduce(Taint::union)
                .map(|taint| {
                    let prefix = tpl
                        .quasis
                        .first()
                        .and_then(|quasi| quasi.cooked.as_ref())
                        .map(|cooked| cooked.to_string_lossy().into_owned());
                    Taint {
                        nav_safe: prefix.is_some_and(|p| nav_prefix_is_fixed(&p)),
                        ..taint.laundered()
                    }
                }),
            // Tagged template: the tag function receives the substitutions;
            // an unknown tag (`String.raw`, a formatter, ...) plausibly
            // interpolates them, so taint propagates from substitutions.
            Expr::TaggedTpl(tagged) => tagged
                .tpl
                .exprs
                .iter()
                .filter_map(|e| self.classify_depth(e, depth + 1))
                .reduce(Taint::union)
                .map(Taint::laundered),
            // Ternary: either branch may be the value. A constant test
            // prunes the dead branch (same rule as `if` arms).
            Expr::Cond(cond) => match super::super::ast::constant_condition(&cond.test) {
                Some(true) => self.classify_depth(&cond.cons, depth + 1),
                Some(false) => self.classify_depth(&cond.alt, depth + 1),
                None => Taint::union_opt(
                    self.classify_depth(&cond.cons, depth + 1),
                    self.classify_depth(&cond.alt, depth + 1),
                ),
            }
            .map(Taint::laundered),
            // `await taintedPromise` resolves to the tainted value.
            Expr::Await(awaited) => {
                // `await asyncFn(...)`: the summary's return taint
                // materialises here, not at the call.
                if let Expr::Call(call) = &*awaited.arg {
                    if let Callee::Expr(callee) = &call.callee {
                        if let Some(function) = self.resolve_callable(callee) {
                            if function.is_async {
                                return self
                                    .summary_return_taint(&function, &call.args, depth + 1)
                                    .map(Taint::laundered);
                            }
                        }
                    }
                }
                self.classify_depth(&awaited.arg, depth + 1)
                    .map(Taint::laundered)
            }
            // Sequence expression evaluates to its last operand.
            Expr::Seq(seq) => seq
                .exprs
                .last()
                .and_then(|last| self.classify_depth(last, depth + 1)),
            // Assignment as a value: `el.innerHTML = (x = location.hash)`,
            // `el.innerHTML = (x += location.hash)`. Compound numeric ops
            // (`x -= tainted`) yield a number; `+=`/`||=`/`&&=`/`??=` union
            // the previous value with the right-hand side.
            Expr::Assign(assign) => self.classify_assign_value(assign, depth + 1),
            // Object/array literals carrying tainted members are tainted
            // containers (see the heap model in `visit`): reading a member
            // back out, spreading, or stringifying keeps the taint.
            Expr::Object(object) => object
                .props
                .iter()
                .filter_map(|prop| match prop {
                    swc_core::ecma::ast::PropOrSpread::Spread(spread) => {
                        self.classify_depth(&spread.expr, depth + 1)
                    }
                    swc_core::ecma::ast::PropOrSpread::Prop(prop) => match &**prop {
                        swc_core::ecma::ast::Prop::KeyValue(kv) => {
                            self.classify_depth(&kv.value, depth + 1)
                        }
                        swc_core::ecma::ast::Prop::Shorthand(id) => self.lookup(id.sym.as_ref()),
                        _ => None,
                    },
                })
                .reduce(Taint::union)
                .map(Taint::laundered),
            Expr::Array(array) => array
                .elems
                .iter()
                .flatten()
                .filter_map(|elem| self.classify_depth(&elem.expr, depth + 1))
                .reduce(Taint::union)
                .map(Taint::laundered),
            // Everything else yields a value that cannot carry the tainted
            // text itself: literals, `typeof`/`!`/`-`/`void`/`delete`
            // (boolean/number/type-name), comparisons and arithmetic
            // (handled above by omission), update expressions (number),
            // `yield` (value is whatever `next()` sends in, not the yielded
            // operand), function/class expressions (their source text is
            // developer-written), `this`/`super`/meta properties, JSX
            // elements (child expressions are visited separately), and
            // private names. Unknown forms are *not* assumed clean when a
            // sub-expression is tainted unless the form's result type rules
            // it out, as enumerated here.
            Expr::Lit(_)
            | Expr::Unary(_)
            | Expr::Bin(_)
            | Expr::Update(_)
            | Expr::Yield(_)
            | Expr::Fn(_)
            | Expr::Arrow(_)
            | Expr::Class(_)
            | Expr::This(_)
            | Expr::MetaProp(_)
            | Expr::PrivateName(_)
            | Expr::JSXElement(_)
            | Expr::JSXFragment(_)
            | Expr::JSXMember(_)
            | Expr::JSXNamespacedName(_)
            | Expr::SuperProp(_)
            | Expr::JSXEmpty(_)
            | Expr::Invalid(_) => None,
        }
    }

    fn classify_member(&self, m: &MemberExpr, depth: usize) -> Option<Taint> {
        if depth > crate::js_parse::MAX_AST_DEPTH {
            return None;
        }
        if member_prop_name(m).as_deref() == Some("length") {
            return None;
        }
        if let Some(path) = member_expr_path(m) {
            if let Some((label, tier)) = known_source(&path)
                .filter(|_| !self.is_bound(path.split('.').next().unwrap_or_default()))
            {
                return Some(Taint::direct(label, tier));
            }
            if let Some(taint) = self.namespace_member(&path) {
                return Some(taint);
            }
        }
        if let Some(path) = member_expr_path(m) {
            let tail = super::super::sources::global_tail(&path);
            // Non-source properties of the `location` object itself
            // (`location.origin`, `.protocol`, `.host`, ...) are constrained
            // to the current origin; the object being a source must not
            // taint them by fallback. Same for the storage API methods.
            if tail.starts_with("location.")
                || matches!(
                    tail,
                    "localStorage.setItem"
                        | "localStorage.removeItem"
                        | "localStorage.clear"
                        | "localStorage.key"
                        | "sessionStorage.setItem"
                        | "sessionStorage.removeItem"
                        | "sessionStorage.clear"
                        | "sessionStorage.key"
                )
            {
                return None;
            }
        }
        // Property of a tainted value stays tainted (conservative), except
        // the heap model in `visit` may know this exact property is clean;
        // that refinement lives in `classify` callers via stored property
        // state checked here.
        if let Some(taint) = self.property_taint(m) {
            return taint;
        }
        // Recognizable form-value read (PR3 #72): `….value` on a DOM
        // lookup, a `document.forms` chain, a form-named binding's
        // field, or a form-event handler's `event.target`. The heap
        // verdict above wins first, so a known-clean recorded field
        // on a form-named data object stays clean. A generic
        // `config.value` matches none of the shapes and falls through.
        if member_prop_name(m).as_deref() == Some("value") && self.is_form_value_member(m) {
            return Some(Taint::direct(
                FORM_VALUE_ORIGIN.to_owned(),
                Tier::Conditional,
            ));
        }
        self.classify_depth(&m.obj, depth + 1).map(Taint::laundered)
    }

    /// Is `name` the event parameter of an enclosing form-event
    /// handler (`is_target` = destructured `({target})`), unshadowed
    /// by any inner function's parameters?
    fn form_event_param(&self, name: &str) -> Option<bool> {
        for (index, frame) in self.fn_frames.iter().enumerate().rev() {
            if let Some((param, is_target)) = &frame.event_param {
                if param == name {
                    let shadowed = self.fn_frames[index + 1..]
                        .iter()
                        .any(|frame| frame.bound.iter().any(|b| b == name));
                    return (!shadowed).then_some(*is_target);
                }
            }
        }
        None
    }

    /// Recognizable form-value member shapes (PR3 #72); `m` is the
    /// `.value` access itself. Intermediate element variables
    /// (`const i = document.querySelector('input'); i.value`) are
    /// deliberately not matched here — that is issue #73.
    fn is_form_value_member(&self, m: &MemberExpr) -> bool {
        let obj = match &*m.obj {
            Expr::Paren(p) => &*p.expr,
            other => other,
        };
        // `document.getElementById(…).value`,
        // `document.querySelector(…).value`.
        if matches!(
            self.document_call_method(obj).as_deref(),
            Some("getElementById" | "querySelector")
        ) {
            return true;
        }
        // Indexed collection / jQuery element access:
        // `document.querySelectorAll(…)[i].value` (and the
        // `getElementsBy*` family), `$(sel)[0].value`.
        if let Expr::Member(indexed) = obj {
            if member_prop_name(indexed).is_none() {
                if matches!(
                    self.document_call_method(&indexed.obj).as_deref(),
                    Some(
                        "querySelectorAll"
                            | "getElementsByName"
                            | "getElementsByClassName"
                            | "getElementsByTagName"
                    )
                ) {
                    return true;
                }
                if let Expr::Call(call) = &*indexed.obj {
                    if let Callee::Expr(callee) = &call.callee {
                        if matches!(&**callee, Expr::Ident(id) if matches!(id.sym.as_ref(), "$" | "jQuery"))
                        {
                            return true;
                        }
                    }
                }
            }
        }
        if let Expr::Call(call) = obj {
            // `document.querySelectorAll(…).item(i).value`.
            if let Callee::Expr(callee) = &call.callee {
                if let Expr::Member(item) = &**callee {
                    if member_prop_name(item).as_deref() == Some("item")
                        && matches!(
                            self.document_call_method(&item.obj).as_deref(),
                            Some(
                                "querySelectorAll"
                                    | "getElementsByName"
                                    | "getElementsByClassName"
                                    | "getElementsByTagName"
                            )
                        )
                    {
                        return true;
                    }
                }
            }
        }
        let Some((root, segments)) = member_chain(obj) else {
            return false;
        };
        match root {
            Expr::Ident(id) => {
                let name = id.sym.as_ref();
                // `document.forms[…].elements[…].value`,
                // `document.forms.myForm.input.value`: at least a form
                // and a field segment past `forms` (a bare
                // `document.forms.myForm.value` is the form element).
                if self.is_document_global(root)
                    && segments.len() >= 3
                    && segments[0] == ChainSegment::Prop("forms".to_owned())
                {
                    return true;
                }
                if matches!(name, "window" | "self")
                    && !self.is_bound(name)
                    && segments.len() >= 4
                    && segments[0] == ChainSegment::Prop("document".to_owned())
                    && segments[1] == ChainSegment::Prop("forms".to_owned())
                {
                    return true;
                }
                // `event.target.value` inside a submit/input/change
                // handler, or `target.value` destructured from it.
                if segments == [ChainSegment::Prop("target".to_owned())]
                    && self.form_event_param(name) == Some(false)
                {
                    return true;
                }
                if segments.is_empty() && self.form_event_param(name) == Some(true) {
                    return true;
                }
                // `form.<field>.value`, `loginForm.elements[0].value`:
                // a form-named binding plus at least a field segment
                // (bare `form.value` / `form.elements.value` are the
                // form/collection itself, not a field read).
                is_form_like_name(name)
                    && !segments.is_empty()
                    && segments != [ChainSegment::Prop("elements".to_owned())]
            }
            // `this.form.<field>.value`, or `this.<field>.value`
            // inside a form-event handler where `this` is the form
            // (`form.onsubmit = function () { … this.username.value }`).
            Expr::This(_) => {
                (segments.len() >= 2
                    && matches!(&segments[0], ChainSegment::Prop(prop) if is_form_like_name(prop)))
                    || (!segments.is_empty()
                        && segments != [ChainSegment::Prop("elements".to_owned())]
                        && self
                            .fn_frames
                            .last()
                            .is_some_and(|frame| frame.is_form_handler))
            }
            _ => false,
        }
    }

    /// Value taint of an assignment expression (see `Expr::Assign` above).
    fn classify_assign_value(&self, assign: &AssignExpr, depth: usize) -> Option<Taint> {
        let right = self.classify_depth(&assign.right, depth + 1);
        match assign.op {
            AssignOp::Assign => right,
            AssignOp::AddAssign
            | AssignOp::AndAssign
            | AssignOp::OrAssign
            | AssignOp::NullishAssign => {
                let previous = match &assign.left {
                    AssignTarget::Simple(SimpleAssignTarget::Ident(bi)) => {
                        self.lookup(bi.id.sym.as_ref())
                    }
                    AssignTarget::Simple(SimpleAssignTarget::Member(m)) => {
                        self.classify_member(m, depth + 1)
                    }
                    _ => None,
                };
                Taint::union_opt(previous, right)
            }
            // `-=`, `*=`, `/=`, `%=`, `**=`, shifts and bitwise ops coerce
            // to number/bigint: the result cannot carry markup.
            _ => None,
        }
    }

    /// Remember that `name` holds a regex literal (stored in the scope
    /// map under a marker key), or forget it on any other assignment.
    pub(in super::super) fn note_regex_binding(&mut self, name: &str, expr: &Expr) {
        let key = format!("{name}\0\u{1}regex");
        let source = regex_literal_source(expr);
        if let Some(scope) = self.scopes.last_mut() {
            match source {
                Some(source) => {
                    scope.insert(key, Some(Taint::from_origin(source)));
                }
                None => {
                    scope.remove(&key);
                }
            }
        }
    }

    pub(super) fn regex_source_of(&self, expr: &Expr) -> Option<String> {
        if let Some(source) = regex_literal_source(expr) {
            return Some(source);
        }
        match expr {
            Expr::Paren(p) => self.regex_source_of(&p.expr),
            Expr::Ident(id) => {
                let key = format!("{}\0\u{1}regex", id.sym.as_ref());
                self.scopes
                    .iter()
                    .rev()
                    .find_map(|scope| scope.get(&key))
                    .cloned()
                    .flatten()
                    .map(|taint| taint.origin)
            }
            _ => None,
        }
    }
}
