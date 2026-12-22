//! Expression taint classification: the flow rules that decide whether
//! an expression carries attacker-controlled text.

use super::super::ast::{member_expr_path, member_prop_name};
use super::super::sources::{known_source, Tier};
use super::origin::regex_literal_source;
use super::{
    literal_prefix, member_chain, nav_prefix_is_fixed, ChainSegment, ElemKind, Taint, TaintVisitor,
    COMPONENT_PROP_ORIGIN, FORM_VALUE_ORIGIN,
};
use swc_core::ecma::ast::{
    AssignExpr, AssignOp, AssignTarget, BinaryOp, CallExpr, Callee, Expr, MemberExpr, OptChainBase,
    SimpleAssignTarget,
};

/// Does this literal text end inside an HTML tag attribute, so an
/// interpolated value lands in attribute context
/// (`` `<input placeholder="${v}">` ``, `` `<a href=${v}>` ``,
/// `` `<div ${v}>` ``)? A value encoded only for element content
/// (`<`/`>` neutralised, quotes live) breaks out there, so its
/// `html_safe` verdict must not suppress the flow.
fn in_html_attribute(literal: &str) -> bool {
    let Some(open) = literal.rfind('<') else {
        return false;
    };
    let tail = &literal[open..];
    if tail.contains('>') {
        return false;
    }
    // Inside a quoted attribute value.
    if tail.matches('"').count() % 2 == 1 || tail.matches('\'').count() % 2 == 1 {
        return true;
    }
    // Unquoted attribute value (`href=${v}`, `href=/x${v}`).
    if let Some(eq) = tail.rfind('=') {
        let after = &tail[eq + 1..];
        if !after.chars().any(char::is_whitespace) {
            return true;
        }
    }
    // Attribute-name position (`<div ${v}>`): spaces/quotes in the
    // value inject new attributes.
    tail.len() > 1
        && tail.ends_with(char::is_whitespace)
        && tail[1..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
}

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
                let left_taint = self.classify_depth(&bin.left, depth + 1);
                let mut right_taint = self.classify_depth(&bin.right, depth + 1);
                // `'<input placeholder="' + v + '">'`: content-only
                // encoding does not survive attribute context.
                if bin.op == BinaryOp::Add
                    && literal_prefix(&bin.left).is_some_and(|prefix| in_html_attribute(&prefix))
                {
                    if let Some(taint) = &mut right_taint {
                        if !taint.attr_safe {
                            taint.html_safe = false;
                        }
                    }
                }
                let merged = Taint::union_opt(left_taint, right_taint);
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
                .enumerate()
                .filter_map(|(index, e)| {
                    let mut taint = self.classify_depth(e, depth + 1)?;
                    // Attribute interpolation downgrades a
                    // content-only encoding (see `in_html_attribute`).
                    let literal_before: String = tpl
                        .quasis
                        .iter()
                        .take(index + 1)
                        .filter_map(|quasi| quasi.cooked.as_ref())
                        .map(|cooked| cooked.to_string_lossy().into_owned())
                        .collect();
                    if in_html_attribute(&literal_before) && !taint.attr_safe {
                        taint.html_safe = false;
                    }
                    Some(taint)
                })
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
        // `arguments[i]` reads parameter `i` of the enclosing plain
        // function (PR3 #75); arrows inherit it. A local binding
        // named `arguments` shadows the implicit object.
        if let Expr::Ident(id) = &*m.obj {
            if id.sym.as_ref() == "arguments" && !self.is_bound("arguments") {
                if let swc_core::ecma::ast::MemberProp::Computed(computed) = &m.prop {
                    if let Expr::Lit(swc_core::ecma::ast::Lit::Num(num)) = &*computed.expr {
                        if num.value >= 0.0 && num.value < 16.0 {
                            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                            let index = num.value as usize;
                            let plain = self.fn_frames.iter().rev().find_map(|frame| match &frame
                                .arguments
                            {
                                super::ArgumentsKind::Plain {
                                    origins,
                                    unverified,
                                } => Some((origins, *unverified)),
                                super::ArgumentsKind::Inherited => None,
                            });
                            if let Some((origins, unverified)) = plain {
                                return match origins.get(index) {
                                    Some(Some(origin)) => Some(Taint::from_origin(origin.clone())),
                                    _ if unverified => Some(Taint::from_origin(
                                        super::UNVERIFIED_CALLER_ORIGIN.to_owned(),
                                    )),
                                    _ => None,
                                };
                            }
                            return None;
                        }
                    }
                }
            }
        }
        // Recognizable form-value read (PR3 #72): `….value` on a DOM
        // lookup, a `document.forms` chain, a form-named binding's
        // field, or a form-event handler's `event.target`. The heap
        // verdict above wins first, so a known-clean recorded field
        // on a form-named data object stays clean. A generic
        // `config.value` matches none of the shapes and falls through.
        // Component prop read (PR3 #74): `this.props.*` inside a
        // component class method (arrows capture the instance; a
        // nested plain function resets it). The heap verdict above
        // still wins for a recorded-clean property.
        if self.is_this_props_member(m) {
            return Some(Taint::direct(
                COMPONENT_PROP_ORIGIN.to_owned(),
                Tier::Conditional,
            ));
        }
        if member_prop_name(m).as_deref() == Some("value") && self.is_form_value_member(m) {
            return Some(Taint::direct(
                FORM_VALUE_ORIGIN.to_owned(),
                Tier::Conditional,
            ));
        }
        // An element-producing read (`list[0]`, `f.username`,
        // `el.parentElement`) is an element, not a tainted string:
        // it must not inherit the container's taint by fallback.
        // Recorded heap state above still wins for exact properties.
        if self.element_kind_of(&Expr::Member(m.clone())).is_some() {
            return None;
        }
        self.classify_depth(&m.obj, depth + 1).map(Taint::laundered)
    }

    /// Is `name` the event parameter of an enclosing form-event
    /// handler (`is_target` = destructured `({target})`), unshadowed
    /// by any inner function's parameters?
    pub(super) fn form_event_param(&self, name: &str) -> Option<bool> {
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

    /// Recognizable form-value member shapes (PR3 #72 direct shapes,
    /// #73 intermediate bindings); `m` is the `.value` access itself.
    /// The read seeds exactly when the object expression is a tracked
    /// or recognizable control element: a DOM lookup
    /// (`document.querySelector(…).value`), a `document.forms` /
    /// form-named field, a form-event handler's `event.target`, or a
    /// variable bound to any of those (`const i =
    /// document.querySelector('input'); i.value`). A generic
    /// `config.value`, a bare form/collection `.value`, and a binding
    /// reassigned or shadowed away from an element match none of
    /// these and fall through.
    /// Is this member access `this.props` or `this.props.<field>…`
    /// where `this` is a component instance (PR3 #74)?
    fn is_this_props_member(&self, m: &MemberExpr) -> bool {
        if !self
            .fn_frames
            .last()
            .is_some_and(|frame| frame.this_is_component)
        {
            return false;
        }
        match member_chain(&Expr::Member(m.clone())) {
            Some((Expr::This(_), segments)) => matches!(
                segments.first(),
                Some(ChainSegment::Prop(prop)) if prop == "props"
            ),
            _ => false,
        }
    }

    fn is_form_value_member(&self, m: &MemberExpr) -> bool {
        self.element_kind_of(&m.obj) == Some(ElemKind::Control)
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
        let source = regex_literal_source(expr).or_else(|| match expr {
            Expr::Ident(id) if id.sym.as_ref() != name => self.regex_source_of(expr),
            _ => None,
        });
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
