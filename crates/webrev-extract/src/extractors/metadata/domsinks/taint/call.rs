//! Call-expression taint classification: sanitizers, contextual
//! encoders, summarized callables and unknown-call propagation.

use super::super::ast::{member_expr_path, member_prop_name};
use super::super::sinks::{
    NON_STRING_PLAIN_CALLS, NON_STRING_RESULT_CALLS, SIDE_EFFECT_METHOD_CALLS,
};
use super::super::sources::{
    DECODER_CALLS, HTML_ENCODER_CALLS, HTML_ENCODER_PATHS, SANITIZER_CALLS, SANITIZER_PATHS,
    TAINT_PRESERVING_CALLS,
};
use super::origin::regex_is_html_safe;
use super::{replace_escapes_char, Taint, TaintVisitor, REQUIRED_ESCAPED};
use std::collections::BTreeSet;
use swc_core::ecma::ast::{CallExpr, Callee, Expr, ExprOrSpread, NewExpr, OptChainBase};

impl TaintVisitor {
    #[allow(clippy::too_many_lines)] // exhaustive callee-form match
    pub(in super::super) fn classify_call(&self, call: &CallExpr, depth: usize) -> Option<Taint> {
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
        // Summarized callable (TECH-4 registry): its return verdict
        // replaces generic unknown-call propagation, so a callee that
        // sanitizes cleans the result and a param→return flow carries
        // the argument. Recognised sanitizer/encoder paths keep
        // priority over a same-named local summary.
        if call.args.iter().all(|arg| arg.spread.is_none()) {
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
                        nav_safe: is_script_url,
                        ..taint.transformed(&transformation)
                    })
            }
            Expr::Ident(id) if HTML_ENCODER_CALLS.contains(&id.sym.as_ref()) => self
                .first_tainted_arg(&call.args, depth + 1)
                .map(|taint| Taint {
                    html_safe: true,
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
                match replace_escapes_char(&call.args) {
                    Some(ch) => {
                        let mut escaped = BTreeSet::from([ch]);
                        let base = self.replace_chain_base(&m.obj, &mut escaped, depth + 1)?;
                        if REQUIRED_ESCAPED.iter().all(|c| escaped.contains(c)) {
                            // Entity-encoding `<`/`>` makes the value safe
                            // for HTML interpolation, not for code/navigation.
                            Some(Taint {
                                html_safe: true,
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
                call.args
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
        args.iter()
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
                        if let Some(ch) = replace_escapes_char(&call.args) {
                            escaped.insert(ch);
                            return self.replace_chain_base(&m.obj, escaped, depth + 1);
                        }
                    }
                }
            }
        }
        self.classify_depth(expr, depth + 1)
    }
}
