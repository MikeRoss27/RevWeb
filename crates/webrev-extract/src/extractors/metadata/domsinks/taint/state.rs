//! Visitor state: scopes, callable-summary resolution and variable
//! binding bookkeeping for [`TaintVisitor`].

use super::super::ast::{member_expr_path, member_prop_name};
use super::super::sinks::{NON_STRING_RESULT_CALLS, SIDE_EFFECT_METHOD_CALLS};
use super::{member_chain, ChainSegment, ImportedFunction, Taint, TaintVisitor};
use std::collections::{BTreeMap, BTreeSet};
use swc_core::ecma::ast::{Callee, Expr, ExprOrSpread};

impl TaintVisitor {
    pub(in super::super) fn new() -> Self {
        Self {
            scopes: vec![BTreeMap::new()],
            imported_functions: BTreeMap::new(),
            dispatch_functions: BTreeMap::new(),
            method_functions: BTreeMap::new(),
            registry_keys: BTreeSet::new(),
            registry_spans: BTreeMap::new(),
            module_calls_only: false,
            linked_trace_locations: BTreeMap::new(),
            handler_spans: BTreeSet::new(),
            form_handler_spans: BTreeSet::new(),
            fn_frames: Vec::new(),
            seeded_params: BTreeMap::new(),
            heap_used: false,
            traces: Vec::new(),
            trace_contexts: Vec::new(),
            trace_scores: Vec::new(),
            traced_spans: Vec::new(),
            visit_depth: 0,
        }
    }

    /// Is `name` bound by user code in any enclosing scope (parameter,
    /// declaration, import)? A bound `location`/`document`/`localStorage`/
    /// `eval`/... is not the global, so source/sink recognition of the
    /// global must not fire on it. (A tainted binding is found by `lookup`
    /// before this check matters.)
    pub(in super::super) fn is_bound(&self, name: &str) -> bool {
        self.scopes.iter().any(|scope| scope.contains_key(name))
    }

    /// Is this expression the `document` global (optionally `window.`/
    /// `self.`-prefixed), unshadowed?
    pub(super) fn is_document_global(&self, expr: &Expr) -> bool {
        match member_chain(expr) {
            Some((Expr::Ident(id), segments)) => {
                let name = id.sym.as_ref();
                if self.is_bound(name) {
                    return false;
                }
                match segments.as_slice() {
                    [] => name == "document",
                    [ChainSegment::Prop(prop)] => {
                        matches!(name, "window" | "self") && prop == "document"
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }

    /// `document.<method>(...)` call shape, returning the method name.
    pub(super) fn document_call_method(&self, expr: &Expr) -> Option<String> {
        let Expr::Call(call) = expr else {
            return None;
        };
        let Callee::Expr(callee) = &call.callee else {
            return None;
        };
        let Expr::Member(m) = &**callee else {
            return None;
        };
        if call.args.is_empty() || call.args.iter().any(|arg| arg.spread.is_some()) {
            return None;
        }
        if self.is_document_global(&m.obj) {
            member_prop_name(m)
        } else {
            None
        }
    }

    pub(in super::super) fn lookup(&self, name: &str) -> Option<Taint> {
        self.scopes
            .iter()
            .rev()
            .find_map(|s| s.get(name))
            .cloned()
            .flatten()
            .map(Taint::laundered)
    }

    /// Taint of a binding as a whole: its own taint, or — for a container
    /// — the taint of any recorded property (spread/destructuring/
    /// stringification of the container carries it).
    pub(in super::super) fn lookup_container(&self, name: &str) -> Option<Taint> {
        if let Some(taint) = self.lookup(name) {
            return Some(taint);
        }
        if !self.heap_used {
            return None;
        }
        let prefix = format!("{name}\0");
        self.scopes
            .iter()
            .rev()
            .flat_map(|scope| scope.iter())
            .filter(|(key, _)| key.starts_with(&prefix) && !key.contains('\u{1}'))
            .find_map(|(_, state)| state.clone())
            .map(Taint::laundered)
    }

    pub(in super::super) fn insert_var(&mut self, name: String, origin: String) {
        self.insert_taint(name, Taint::from_origin(origin));
    }

    pub(in super::super) fn insert_taint(&mut self, name: String, taint: Taint) {
        if let Some(top) = self.scopes.last_mut() {
            top.insert(name, Some(taint.laundered()));
        }
    }

    /// `name` is a plain binding or a seeded `namespace.export` path; an inner
    /// binding of the plain name or of the namespace hides it.
    pub(in super::super) fn imported_function(&self, name: &str) -> Option<&ImportedFunction> {
        let root = name.split('.').next().unwrap_or(name);
        if self
            .scopes
            .iter()
            .skip(1)
            .any(|scope| scope.contains_key(root))
        {
            return None;
        }
        self.imported_functions.get(name)
    }

    /// Drop a callable summary on rebinding — unless the registry
    /// owns the key (see `registry_keys`).
    pub(in super::super) fn forget_callable(&mut self, name: &str) {
        if !self.registry_keys.contains(name) {
            self.imported_functions.remove(name);
        }
    }

    /// Resolve a call target to a summary (TECH-4): plain name,
    /// exact member path (`handlers.render`, `ns.export`), computed
    /// dispatch on a known owner (`handlers[type]` → union), or a
    /// known method name on an unknown receiver (`obj.render`).
    /// A shadowed root binding resolves to nothing.
    pub(in super::super) fn resolve_callable(&self, callee: &Expr) -> Option<ImportedFunction> {
        match callee {
            Expr::Paren(paren) => self.resolve_callable(&paren.expr),
            Expr::Ident(id) => self.imported_function(id.sym.as_ref()).cloned(),
            Expr::Member(m) => {
                if let Some(path) = member_expr_path(m) {
                    if let Some(function) = self.imported_function(&path) {
                        return Some(function.clone());
                    }
                }
                // Computed dispatch: `handlers[type](...)`.
                if member_prop_name(m).is_none() {
                    if let Some(owner) = super::super::ast::member_path(&m.obj) {
                        let root = owner.split('.').next().unwrap_or(&owner);
                        if !self
                            .scopes
                            .iter()
                            .skip(1)
                            .any(|scope| scope.contains_key(root))
                        {
                            if let Some(function) = self.dispatch_functions.get(&owner) {
                                return Some(function.clone());
                            }
                        }
                    }
                    return None;
                }
                // Known method name on an unknown receiver. Built-in
                // sink/string/event method names are never resolved
                // this way: `el.html(x)` stays the jQuery sink and
                // `s.slice(x)` stays a string method even if user
                // code defines same-named methods elsewhere.
                let prop = member_prop_name(m)?;
                if NON_STRING_RESULT_CALLS.contains(&prop.as_str())
                    || SIDE_EFFECT_METHOD_CALLS.contains(&prop.as_str())
                    || matches!(
                        prop.as_str(),
                        "html"
                            | "append"
                            | "prepend"
                            | "before"
                            | "after"
                            | "replaceWith"
                            | "write"
                            | "writeln"
                            | "insertAdjacentHTML"
                            | "setHTMLUnsafe"
                            | "eval"
                            | "then"
                            | "catch"
                            | "finally"
                            | "forEach"
                            | "map"
                            | "filter"
                            | "slice"
                            | "substring"
                            | "substr"
                            | "replace"
                            | "replaceAll"
                            | "split"
                            | "join"
                            | "trim"
                            | "toString"
                            | "valueOf"
                            | "get"
                            | "set"
                            | "has"
                            | "add"
                            | "delete"
                            | "assign"
                            | "open"
                            | "sanitize"
                            | "createHTML"
                    )
                {
                    return None;
                }
                // A receiver that is a plain local object with no
                // such method must not resolve to another object's
                // method: only unknown/computed receivers (call
                // results, `this`, parameters) use the by-name map.
                if let Some(path) = super::super::ast::member_path(&m.obj) {
                    let root = path.split('.').next().unwrap_or(&path);
                    let root_is_registry_owner = self
                        .registry_keys
                        .iter()
                        .any(|key| key == root || key.starts_with(&format!("{root}.")));
                    if root_is_registry_owner || path == "this" {
                        // `this.render(...)` inside a class/object is
                        // exactly the by-name case.
                        if path != "this" {
                            return None;
                        }
                    }
                }
                // By-name resolution: the receiver's type is unknown,
                // so even a unique summary is degraded.
                self.method_functions
                    .get(&prop)
                    .cloned()
                    .map(|mut function| {
                        function.ambiguous = true;
                        function
                    })
            }
            _ => None,
        }
    }

    /// Return taint of a summarized call: the source-based return
    /// plus each parameter→return flow substituted with the actual
    /// argument taint. No return flow means the callee's result is
    /// clean (e.g. it sanitizes) — that is the summary's verdict.
    pub(in super::super) fn summary_return_taint(
        &self,
        function: &ImportedFunction,
        args: &[ExprOrSpread],
        depth: usize,
    ) -> Option<Taint> {
        let mut result = function.returns.clone().map(|origin| Taint {
            ambiguous: function.ambiguous,
            html_safe: function.returns_html_safe,
            nav_safe: function.returns_nav_safe,
            ..Taint::from_origin(origin)
        });
        for (index, suffix, html_safe, nav_safe) in &function.param_returns {
            let Some(arg) = args.get(*index).filter(|arg| arg.spread.is_none()) else {
                continue;
            };
            if let Some(taint) = self.classify_depth(&arg.expr, depth + 1) {
                let substituted = Taint {
                    origin: format!("{}{suffix}", taint.origin),
                    direct: false,
                    html_safe: *html_safe || taint.html_safe && suffix.is_empty(),
                    nav_safe: *nav_safe,
                    ambiguous: taint.ambiguous || function.ambiguous,
                    ..taint
                };
                result = Taint::union_opt(result, Some(substituted));
            }
        }
        result
    }

    /// Taint of `namespace.export` for a namespace import. The dotted key only
    /// exists at module scope, so any inner binding of the namespace hides it.
    pub(super) fn namespace_member(&self, path: &str) -> Option<Taint> {
        let (namespace, _) = path.split_once('.')?;
        if self
            .scopes
            .iter()
            .skip(1)
            .any(|scope| scope.contains_key(namespace))
        {
            return None;
        }
        self.scopes
            .first()?
            .get(path)
            .cloned()
            .flatten()
            .map(Taint::laundered)
    }

    pub(in super::super) fn clear_var(&mut self, name: &str) {
        self.forget_callable(name);
        for scope in self.scopes.iter_mut().rev() {
            if let Some(value) = scope.get_mut(name) {
                *value = None;
                return;
            }
        }
    }
}
