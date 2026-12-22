//! Call-expression taint classification: sanitizers, contextual
//! encoders, summarized callables and unknown-call propagation.

use super::super::ast::{member_expr_path, member_prop_name};
use super::super::sinks::{
    NON_STRING_PLAIN_CALLS, NON_STRING_RESULT_CALLS, SIDE_EFFECT_METHOD_CALLS,
};
use super::super::sources::{
    Tier, DECODER_CALLS, HTML_ENCODER_CALLS, HTML_ENCODER_PATHS, SANITIZER_CALLS, SANITIZER_PATHS,
    TAINT_PRESERVING_CALLS,
};
use super::origin::{regex_is_html_safe, replace_neutralizes_chars};
use super::{
    expanded_args, is_formdata_like_name, receiver_is_jquery, ElemKind, Taint, TaintVisitor,
    FORM_VALUE_ORIGIN, REQUIRED_ESCAPED,
};
use std::collections::BTreeSet;
use swc_core::ecma::ast::{CallExpr, Callee, Expr, ExprOrSpread, NewExpr, OptChainBase};

impl TaintVisitor {
    /// Is this expression a `new FormData(…)` construction (global
    /// unshadowed, or `window.FormData`)?
    fn is_new_formdata(&self, expr: &Expr) -> bool {
        let Expr::New(new_expr) = expr else {
            return false;
        };
        match &*new_expr.callee {
            Expr::Ident(id) => id.sym.as_ref() == "FormData" && !self.is_bound("FormData"),
            Expr::Member(m) => {
                member_prop_name(m).as_deref() == Some("FormData")
                    && matches!(
                        super::super::ast::member_path(&m.obj).as_deref(),
                        Some("window" | "self")
                    )
            }
            _ => false,
        }
    }

    /// Is this `.get(…)` receiver recognizably a `FormData`: a fresh
    /// construction, a binding tracked from one, or a FormData-named
    /// binding (parameter/import from elsewhere)?
    fn is_formdata_receiver(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Paren(p) => self.is_formdata_receiver(&p.expr),
            Expr::Ident(id) => match self.formdata_binding_state(id.sym.as_ref()) {
                // A tracked binding verdict wins over the name: a
                // `formData` known to hold a `Map` must not seed.
                Some(holds) => holds,
                None => is_formdata_like_name(id.sym.as_ref()),
            },
            other => self.is_new_formdata(other),
        }
    }

    /// Remember whether `name` currently holds a `FormData` (marker
    /// key in the scope map, like the regex binding; a tombstone
    /// `None` records a known non-FormData value so an outer marker
    /// cannot leak past a reassignment or shadowing parameter).
    pub(in super::super) fn note_formdata_binding(&mut self, name: &str, expr: &Expr) {
        let holds = self.is_new_formdata(expr)
            || matches!(expr, Expr::Ident(id) if self.is_tracked_formdata(id.sym.as_ref()));
        let key = format!("{name}\0\u{1}formdata");
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(
                key,
                holds.then(|| Taint::from_origin("formdata".to_owned())),
            );
        }
    }

    /// Tracked `FormData` state of a binding: `Some(true)` holds one,
    /// `Some(false)` is known to hold something else, `None` is
    /// untracked or shadowed by a parameter (name heuristic applies).
    fn formdata_binding_state(&self, name: &str) -> Option<bool> {
        let key = format!("{name}\0\u{1}formdata");
        for scope in self.scopes.iter().rev() {
            if let Some(state) = scope.get(&key) {
                return Some(state.is_some());
            }
            if scope.contains_key(name) {
                return None;
            }
        }
        None
    }

    fn is_tracked_formdata(&self, name: &str) -> bool {
        self.formdata_binding_state(name) == Some(true)
    }

    #[allow(clippy::too_many_lines)] // exhaustive callee-form match
    pub(super) fn classify_call(&self, call: &CallExpr, depth: usize) -> Option<Taint> {
        let Callee::Expr(callee) = &call.callee else {
            return None;
        };
        // `v?.slice(1)`: the callee itself is an optional chain whose base
        // is the member access being called.
        if let Expr::OptChain(chain) = &**callee {
            if let OptChainBase::Member(m) = &*chain.base {
                let member_call = CallExpr {
                    span: call.span,
                    ctxt: call.ctxt,
                    callee: Callee::Expr(Box::new(Expr::Member(m.clone()))),
                    args: call.args.clone(),
                    type_args: call.type_args.clone(),
                };
                return self.classify_call(&member_call, depth + 1);
            }
            return None;
        }
        // Form-value calls (PR3 #72) before summary resolution, so a
        // same-named user method cannot steal the shape: jQuery
        // `$(sel).val()` getter (a setter argument is a write, not a
        // source) and `FormData.get(name)`/`getAll(name)` on a fresh
        // `new FormData(…)`, a tracked binding, or a FormData-named
        // binding. A generic `data.get(name)` / `widget.val()` does
        // not match.
        if let Expr::Member(m) = &**callee {
            match member_prop_name(m).as_deref() {
                Some("val")
                    if call.args.is_empty()
                        && (receiver_is_jquery(&m.obj)
                            || self.element_kind_of(&m.obj) == Some(ElemKind::JQuery)) =>
                {
                    return Some(Taint::direct(
                        FORM_VALUE_ORIGIN.to_owned(),
                        Tier::Conditional,
                    ));
                }
                Some("get" | "getAll")
                    if call.args.len() == 1
                        && call.args[0].spread.is_none()
                        && self.is_formdata_receiver(&m.obj) =>
                {
                    return Some(Taint::direct(
                        FORM_VALUE_ORIGIN.to_owned(),
                        Tier::Conditional,
                    ));
                }
                _ => {}
            }
        }
        // An element-producing call (`document.querySelector(…)`,
        // `list.item(0)`, `$(sel)`) returns an element, not a
        // tainted string: a tainted selector argument must not make
        // the element itself flow into a sink (PR3 #73).
        if self.call_element_kind(call, depth).is_some() {
            return None;
        }
        // Summarized callable (TECH-4 registry): its return verdict
        // replaces generic unknown-call propagation, so a callee that
        // sanitizes cleans the result and a param→return flow carries
        // the argument. Recognised sanitizer/encoder paths keep
        // priority over a same-named local summary.
        if expanded_args(&call.args)
            .iter()
            .all(|arg| arg.spread.is_none())
        {
            let sanitizer_path = match &**callee {
                Expr::Member(m) => member_expr_path(m).is_some_and(|path| {
                    SANITIZER_PATHS.contains(&path.as_str())
                        || HTML_ENCODER_PATHS.contains(&path.as_str())
                }),
                Expr::Ident(id) => {
                    SANITIZER_CALLS.contains(&id.sym.as_ref())
                        || HTML_ENCODER_CALLS.contains(&id.sym.as_ref())
                }
                _ => false,
            };
            if !sanitizer_path {
                if let Some(function) = self.resolve_callable(callee) {
                    if function.is_async {
                        return None;
                    }
                    return self.summary_return_taint(&function, &call.args, depth);
                }
                // Known local callable with no (or an unavailable)
                // summary: its body was analyzed, so unknown-call
                // propagation must not invent a return flow — a
                // pure mutual-recursion cycle has no base case and
                // returns nothing (PR3 #75).
                let callee_path = match &**callee {
                    Expr::Ident(id) => Some(id.sym.to_string()),
                    Expr::Member(m) => member_expr_path(m),
                    _ => None,
                };
                if callee_path.is_some_and(|path| self.registry_keys.contains(&path)) {
                    return None;
                }
            }
        }
        match &**callee {
            // Full HTML sanitizers clear taint entirely (see sources.rs
            // catalogue; a bare home-grown `sanitize()` is not recognised).
            Expr::Member(m)
                if member_expr_path(m)
                    .as_deref()
                    .is_some_and(|path| SANITIZER_PATHS.contains(&path)) =>
            {
                None
            }
            // `createDOMPurify(window).sanitize(...)`.
            Expr::Member(m)
                if member_prop_name(m).as_deref() == Some("sanitize")
                    && matches!(&*m.obj, Expr::Call(inner) if matches!(&inner.callee, Callee::Expr(c) if matches!(&**c, Expr::Ident(id) if id.sym.as_ref() == "createDOMPurify"))) =>
            {
                None
            }
            Expr::Ident(id) if SANITIZER_CALLS.contains(&id.sym.as_ref()) => None,
            // Contextual HTML encoders: safe for HTML sinks only.
            Expr::Member(m)
                if member_expr_path(m)
                    .as_deref()
                    .is_some_and(|path| HTML_ENCODER_PATHS.contains(&path)) =>
            {
                let transformation = member_prop_name(m).unwrap_or_else(|| "encode".into());
                self.first_tainted_arg(&call.args, depth + 1)
                    .map(|taint| Taint {
                        html_safe: true,
                        // he/lodash/Sanitizer encoders escape quotes.
                        attr_safe: true,
                        ..taint.transformed(&transformation)
                    })
            }
            // Trusted Types: `policy.createHTML(tainted)` is the API whose
            // whole purpose is producing a value safe for HTML sinks; the
            // policy itself is not visible statically, so this trusts the
            // policy to actually sanitise (documented assumption).
            // `createScriptURL` likewise guards navigation/script URLs.
            Expr::Member(m)
                if matches!(
                    member_prop_name(m).as_deref(),
                    Some("createHTML" | "createScriptURL")
                ) =>
            {
                let transformation = member_prop_name(m).unwrap_or_else(|| "createHTML".into());
                let is_script_url = transformation == "createScriptURL";
                self.first_tainted_arg(&call.args, depth + 1)
                    .map(|taint| Taint {
                        html_safe: true,
                        attr_safe: false,
                        nav_safe: is_script_url,
                        ..taint.transformed(&transformation)
                    })
            }
            Expr::Ident(id) if HTML_ENCODER_CALLS.contains(&id.sym.as_ref()) => self
                .first_tainted_arg(&call.args, depth + 1)
                .map(|taint| Taint {
                    html_safe: true,
                    // `encodeURI`/`encodeURIComponent` leave `'`
                    // live; home-grown `escapeHtml` conventions vary.
                    attr_safe: matches!(id.sym.as_ref(), "escape" | "btoa"),
                    ..taint.transformed(id.sym.as_ref())
                }),
            // Decoders undo contextual encoding.
            Expr::Ident(id) if DECODER_CALLS.contains(&id.sym.as_ref()) => self
                .first_tainted_arg(&call.args, depth + 1)
                .map(|taint| Taint {
                    html_safe: false,
                    ..taint.transformed(id.sym.as_ref())
                }),
            // `tainted.replace(pattern, entity)`, possibly chained: break taint
            // only once the chain covers both `<` and `>` (see
            // `REQUIRED_ESCAPED`); an unrecognised or incomplete chain falls
            // back to the generic taint-preserving method-call rule below so
            // a lone unrelated `.replace()` call still propagates taint.
            Expr::Member(m)
                if matches!(
                    member_prop_name(m).as_deref(),
                    Some("replace" | "replaceAll")
                ) =>
            {
                let transformation = member_prop_name(m).unwrap_or_else(|| "method".into());
                match replace_neutralizes_chars(&call.args, &transformation) {
                    Some(chars) => {
                        let mut escaped = chars;
                        let base = self.replace_chain_base(&m.obj, &mut escaped, depth + 1)?;
                        if REQUIRED_ESCAPED.iter().all(|c| escaped.contains(c)) {
                            // Entity-encoding `<`/`>` makes the value safe
                            // for HTML interpolation, not for code/navigation.
                            Some(Taint {
                                html_safe: true,
                                // Attribute-safe only when both
                                // quotes are neutralised too.
                                attr_safe: escaped.contains(&'"') && escaped.contains(&'\''),
                                ..base.transformed(&transformation)
                            })
                        } else {
                            Some(base.transformed(&transformation))
                        }
                    }
                    None => self.classify_depth(&m.obj, depth + 1).map(|taint| {
                        // A non-escaping replace can reintroduce markup
                        // into an encoded value via its replacement text.
                        Taint {
                            html_safe: false,
                            attr_safe: false,
                            ..taint.transformed(&transformation)
                        }
                    }),
                }
            }
            // `namespace.exported(...)` for a namespace import.
            Expr::Member(m)
                if member_expr_path(m)
                    .is_some_and(|path| self.imported_function(&path).is_some()) =>
            {
                let function = self.imported_function(&member_expr_path(m)?)?;
                function.returns.clone().map(|origin| Taint {
                    ambiguous: function.ambiguous,
                    ..Taint::from_origin(origin)
                })
            }
            // Container (de)serialisation and copying preserve taint:
            // `JSON.parse(tainted)`, `JSON.stringify(taintedObj)`,
            // `Object.assign({}, tainted)`, `Object.values(tainted)`,
            // `Array.from(tainted)`, `structuredClone(tainted)`,
            // `Promise.resolve(tainted)` (awaited later).
            Expr::Member(m)
                if matches!(
                    member_expr_path(m).as_deref(),
                    Some(
                        "JSON.parse"
                            | "JSON.stringify"
                            | "Object.assign"
                            | "Object.values"
                            | "Object.entries"
                            | "Object.keys"
                            | "Object.freeze"
                            | "Object.seal"
                            | "Object.fromEntries"
                            | "Array.from"
                            | "Array.of"
                            | "Promise.resolve"
                            | "Reflect.get"
                    )
                ) && !self.is_bound(
                    member_expr_path(m)
                        .as_deref()
                        .and_then(|path| path.split('.').next())
                        .unwrap_or_default(),
                ) =>
            {
                let transformation = member_prop_name(m).unwrap_or_else(|| "method".into());
                expanded_args(&call.args)
                    .iter()
                    .filter(|arg| arg.spread.is_none())
                    .filter_map(|arg| self.classify_depth(&arg.expr, depth + 1))
                    .reduce(Taint::union)
                    .map(|taint| taint.transformed(&transformation))
            }
            Expr::Ident(id)
                if id.sym.as_ref() == "structuredClone" && !self.is_bound("structuredClone") =>
            {
                self.first_tainted_arg(&call.args, depth + 1)
                    .map(|taint| taint.transformed("structuredClone"))
            }
            // Regex extraction with a metacharacter-free literal pattern
            // (`/f(oo*)/.exec(tainted)`, `tainted.match(/^[a-z0-9-]+$/)`)
            // can only return matched characters, so the result is
            // HTML-safe. A pattern that can match markup (`.`, `<`, a
            // negated class, ...) falls through to generic propagation.
            Expr::Member(m)
                if matches!(
                    member_prop_name(m).as_deref(),
                    Some("exec" | "match" | "matchAll")
                ) =>
            {
                let prop = member_prop_name(m).unwrap_or_default();
                let regex_expr: Option<&Expr> = if prop == "exec" {
                    Some(&m.obj)
                } else {
                    call.args
                        .first()
                        .filter(|arg| arg.spread.is_none())
                        .map(|arg| &*arg.expr)
                };
                let safe_pattern = regex_expr
                    .and_then(|expr| self.regex_source_of(expr))
                    .is_some_and(|source| regex_is_html_safe(&source));
                let receiver = self.classify_depth(&m.obj, depth + 1);
                let argument = call
                    .args
                    .iter()
                    .filter(|arg| arg.spread.is_none())
                    .filter_map(|arg| self.classify_depth(&arg.expr, depth + 1))
                    .reduce(Taint::union);
                Taint::union_opt(receiver, argument).map(|taint| Taint {
                    html_safe: safe_pattern || taint.html_safe,
                    attr_safe: safe_pattern || taint.attr_safe,
                    ..taint.transformed(&prop)
                })
            }
            // `tainted.method(...)` and `obj.method(tainted)`: an unknown
            // method's result may carry either the receiver's or an
            // argument's taint (string methods, formatters, helpers).
            // Known numeric/boolean-result and side-effect-only methods
            // are excluded.
            Expr::Member(m) => {
                let transformation = member_prop_name(m).unwrap_or_else(|| "method".into());
                if NON_STRING_RESULT_CALLS.contains(&transformation.as_str())
                    || SIDE_EFFECT_METHOD_CALLS.contains(&transformation.as_str())
                {
                    return None;
                }
                let receiver = self.classify_depth(&m.obj, depth + 1);
                let argument = call
                    .args
                    .iter()
                    .filter(|arg| arg.spread.is_none())
                    .filter_map(|arg| self.classify_depth(&arg.expr, depth + 1))
                    .reduce(Taint::union);
                Taint::union_opt(receiver, argument).map(|taint| taint.transformed(&transformation))
            }
            Expr::Ident(id) if self.imported_function(id.sym.as_ref()).is_some() => {
                let function = self.imported_function(id.sym.as_ref())?;
                function.returns.clone().map(|origin| Taint {
                    ambiguous: function.ambiguous,
                    ..Taint::from_origin(origin)
                })
            }
            Expr::Ident(id) if TAINT_PRESERVING_CALLS.contains(&id.sym.as_ref()) => self
                .first_tainted_arg(&call.args, depth + 1)
                .map(|taint| taint.transformed(id.sym.as_ref())),
            // Unknown plain call `wrap(tainted)`: the result may carry the
            // argument (a formatter/helper, or a home-grown `sanitize()`
            // whose name alone proves nothing). Numeric/boolean coercions
            // are excluded above via NON_STRING_PLAIN_CALLS. Summarised
            // local/imported functions are handled by their own arms.
            Expr::Ident(id) if !NON_STRING_PLAIN_CALLS.contains(&id.sym.as_ref()) => call
                .args
                .iter()
                .filter(|arg| arg.spread.is_none())
                .filter_map(|arg| self.classify_depth(&arg.expr, depth + 1))
                .reduce(Taint::union)
                .map(|taint| taint.transformed(id.sym.as_ref())),
            _ => None,
        }
    }

    /// `new URL(tainted)` / `new URLSearchParams(tainted)`, and generally
    /// `new Anything(tainted)`: the constructed object carries the
    /// argument's taint, so a later property read, method call, spread or
    /// stringification is still caught. Constructors whose result is a
    /// number/boolean wrapper (`new Number`, `new Boolean`) or a timestamp
    /// (`new Date` from a string yields a date, whose string form is
    /// normalised) do not carry the text and stay clean.
    pub(in super::super) fn classify_new(&self, new_expr: &NewExpr, depth: usize) -> Option<Taint> {
        let name = match &*new_expr.callee {
            Expr::Ident(id) => id.sym.as_ref().to_owned(),
            Expr::Member(m) => member_prop_name(m)?,
            _ => return None,
        };
        if matches!(name.as_str(), "Number" | "Boolean" | "Date" | "BigInt") {
            return None;
        }
        let args = new_expr.args.as_deref()?;
        self.first_tainted_arg(args, depth + 1)
            .map(|taint| taint.transformed(&format!("new {name}")))
    }

    pub(in super::super) fn first_tainted_arg(
        &self,
        args: &[ExprOrSpread],
        depth: usize,
    ) -> Option<Taint> {
        if depth > crate::js_parse::MAX_AST_DEPTH {
            return None;
        }
        expanded_args(args)
            .iter()
            .filter(|a| a.spread.is_none())
            .find_map(|a| self.classify_depth(&a.expr, depth + 1))
    }

    /// Walk further down a `.replace()` chain, recording each additional
    /// escaped character into `escaped`, until a non-escaping link or the
    /// tainted base value is reached.
    fn replace_chain_base(
        &self,
        expr: &Expr,
        escaped: &mut BTreeSet<char>,
        depth: usize,
    ) -> Option<Taint> {
        if depth > crate::js_parse::MAX_AST_DEPTH {
            return None;
        }
        if let Expr::Paren(p) = expr {
            return self.replace_chain_base(&p.expr, escaped, depth + 1);
        }
        if let Expr::Call(call) = expr {
            if let Callee::Expr(callee) = &call.callee {
                if let Expr::Member(m) = &**callee {
                    if matches!(
                        member_prop_name(m).as_deref(),
                        Some("replace" | "replaceAll")
                    ) {
                        let method = member_prop_name(m).unwrap_or_default();
                        if let Some(chars) = replace_neutralizes_chars(&call.args, &method) {
                            escaped.extend(chars);
                            return self.replace_chain_base(&m.obj, escaped, depth + 1);
                        }
                    }
                }
            }
        }
        self.classify_depth(expr, depth + 1)
    }
}
