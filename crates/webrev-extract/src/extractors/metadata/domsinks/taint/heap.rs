//! Bounded heap taint model (TECH-3): container/property tracking.
//!
//! Model, deliberately simple and sound-ish for a candidate finder:
//!
//! - Property state lives in the ordinary scope maps under composite keys
//!   `name\0prop` (identifiers cannot contain NUL), so lexical scoping,
//!   shadowing and the module-summary may-taint merges apply unchanged.
//! - `o.p = tainted` records `o\0p` tainted *and* marks the container `o`
//!   tainted (so spread, destructuring, `JSON.stringify(o)` and unknown
//!   property reads stay tainted). `o.q = 'clean'` records `o\0q` clean,
//!   and reading exactly `o.q` is clean even on a tainted container —
//!   the mixed-object case is precise for recorded properties and
//!   conservative (tainted) for unrecorded ones.
//! - Arrays use the wildcard property `*` for element taint
//!   (`arr.push(tainted)`, `arr[i] = tainted`); a specific index record
//!   (`arr[0] = 'clean'`) wins over the wildcard for that index.
//! - Reassigning the container (`o = {...}`, `o = 'clean'`) invalidates
//!   all recorded properties before the new value's are recorded.
//! - Caps: at most [`MAX_PROPS_PER_OBJECT`] recorded properties per object
//!   and [`MAX_HEAP_ENTRIES`] heap entries per scope; past the cap only
//!   the wildcard/container taint is kept, so hostile or generated code
//!   cannot blow up the state.

use super::{ElemKind, Taint, TaintVisitor};
use crate::extractors::metadata::domsinks::ast::{fn_or_arrow_span, member_prop_name};
use swc_core::ecma::ast::{
    AssignExpr, AssignOp, AssignTarget, CallExpr, Callee, Expr, Lit, MemberExpr, Pat, Prop,
    PropName, PropOrSpread, SimpleAssignTarget,
};

mod bind;

const MAX_PROPS_PER_OBJECT: usize = 64;
const MAX_HEAP_ENTRIES: usize = 4096;
/// Wildcard property: "some element/property of this container".
const WILDCARD: &str = "*";

fn prop_key(name: &str, prop: &str) -> String {
    format!("{name}\0{prop}")
}

impl TaintVisitor {
    /// Recorded state of `name.prop`: outer `None` = not tracked,
    /// `Some(None)` = tracked clean, `Some(Some(taint))` = tracked tainted.
    #[allow(clippy::option_option)] // three states are the point; see doc above
    fn recorded_prop(&self, name: &str, prop: &str) -> Option<Option<Taint>> {
        let key = prop_key(name, prop);
        self.scopes
            .iter()
            .rev()
            .find_map(|scope| scope.get(&key))
            .cloned()
            .map(|state| state.map(Taint::laundered))
    }

    /// Heap refinement for a member read (see module docs).
    #[allow(clippy::option_option)]
    pub(super) fn property_taint(&self, m: &MemberExpr) -> Option<Option<Taint>> {
        let (name, prop) = member_root_prop(m)?;
        if let Some(state) = self.recorded_prop(&name, &prop) {
            return Some(state);
        }
        // Unrecorded specific property: the wildcard (some element of an
        // array / some property via a dynamic write) still applies.
        if prop != WILDCARD {
            if let Some(state) = self.recorded_prop(&name, WILDCARD) {
                return Some(state);
            }
        }
        None
    }

    fn heap_entry_count(&self) -> usize {
        self.scopes.last().map_or(0, |scope| {
            scope.keys().filter(|key| key.contains('\0')).count()
        })
    }

    fn prop_count(&self, name: &str) -> usize {
        let prefix = format!("{name}\0");
        self.scopes.last().map_or(0, |scope| {
            scope.keys().filter(|key| key.starts_with(&prefix)).count()
        })
    }

    /// Record `name.prop` state in the current scope, honouring the caps.
    /// A tainted property also taints the container binding itself.
    pub(super) fn record_prop(&mut self, name: &str, prop: &str, taint: Option<Taint>) {
        self.heap_used = true;
        if prop != WILDCARD
            && self.recorded_prop(name, prop).is_none()
            && (self.prop_count(name) >= MAX_PROPS_PER_OBJECT
                || self.heap_entry_count() >= MAX_HEAP_ENTRIES)
        {
            // Past the cap: keep only container/wildcard taint.
            if let Some(taint) = taint {
                self.record_prop(name, WILDCARD, Some(taint));
            }
            return;
        }
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(prop_key(name, prop), taint.clone().map(Taint::laundered));
        }
        if let Some(taint) = taint {
            let merged = Taint::union_opt(self.lookup(name), Some(taint));
            if let Some(merged) = merged {
                // Only strengthen an existing/current-scope binding; do not
                // invent a binding for an undeclared global object.
                if self.scopes.last().is_some_and(|s| s.contains_key(name)) {
                    self.insert_taint(name.to_owned(), merged);
                }
            }
        }
    }

    /// Invalidate every recorded property of `name` in the scope that
    /// binds it (or the current scope if unbound there).
    pub(super) fn clear_props(&mut self, name: &str) {
        let prefix = format!("{name}\0");
        let target = self
            .scopes
            .iter()
            .rposition(|scope| scope.contains_key(name))
            .unwrap_or_else(|| self.scopes.len().saturating_sub(1));
        if let Some(scope) = self.scopes.get_mut(target) {
            scope.retain(|key, _| !key.starts_with(&prefix));
        }
    }

    /// Copy recorded properties from one container binding to another
    /// (aliasing `const o = src`, spread `{...src}`).
    pub(super) fn copy_props(&mut self, from: &str, to: &str) {
        let prefix = format!("{from}\0");
        let entries: Vec<(String, Option<Taint>)> = self
            .scopes
            .iter()
            .rev()
            .find(|scope| scope.keys().any(|key| key.starts_with(&prefix)))
            .map(|scope| {
                scope
                    .iter()
                    // Marker keys (`name\0\u{1}element` etc.) are
                    // binding verdicts, not heap properties: copying
                    // one through `record_prop` would taint the alias
                    // container itself. Aliases re-derive their
                    // markers in the `note_*_binding` calls.
                    .filter(|(key, _)| {
                        key.starts_with(&prefix) && !key[prefix.len()..].contains('\u{1}')
                    })
                    .map(|(key, value)| (key[prefix.len()..].to_owned(), value.clone()))
                    .collect()
            })
            .unwrap_or_default();
        for (prop, state) in entries {
            self.record_prop(to, &prop, state);
        }
    }

    /// Record the properties of an object/array literal bound to `name`
    /// (recursing into nested literals with dotted property paths).
    pub(super) fn record_literal_props(&mut self, name: &str, expr: &Expr) {
        self.record_literal_props_at(name, "", expr, 0);
    }

    fn record_literal_props_at(&mut self, name: &str, prefix: &str, expr: &Expr, depth: usize) {
        if depth > 8 {
            return;
        }
        match expr {
            Expr::Paren(p) => self.record_literal_props_at(name, prefix, &p.expr, depth + 1),
            Expr::Object(object) => {
                for prop in &object.props {
                    match prop {
                        PropOrSpread::Spread(spread) => {
                            if let Expr::Ident(id) = &*spread.expr {
                                if prefix.is_empty() {
                                    self.copy_props(id.sym.as_ref(), name);
                                }
                            }
                            if let Some(taint) = self.classify(&spread.expr) {
                                let key = join_prop(prefix, WILDCARD);
                                self.record_prop(name, &key, Some(taint));
                            }
                        }
                        PropOrSpread::Prop(prop) => {
                            let (key, value): (Option<String>, Option<&Expr>) = match &**prop {
                                Prop::KeyValue(kv) => (prop_name(&kv.key), Some(&kv.value)),
                                Prop::Shorthand(id) => (Some(id.sym.as_ref().to_owned()), None),
                                Prop::Assign(assign) => (
                                    Some(assign.key.sym.as_ref().to_owned()),
                                    Some(&assign.value),
                                ),
                                _ => (None, None),
                            };
                            let Some(key) = key else { continue };
                            let full = join_prop(prefix, &key);
                            if let Some(value) = value {
                                let taint = self.classify(value);
                                self.record_prop(name, &full, taint);
                                self.record_literal_props_at(name, &full, value, depth + 1);
                            } else {
                                let taint = self.lookup(&key);
                                self.record_prop(name, &full, taint);
                            }
                        }
                    }
                }
            }
            Expr::Array(array) => {
                for (index, elem) in array.elems.iter().enumerate() {
                    let Some(elem) = elem else { continue };
                    let key = join_prop(prefix, &index.to_string());
                    let taint = self.classify(&elem.expr);
                    if elem.spread.is_some() {
                        if let Some(taint) = taint {
                            self.record_prop(name, &join_prop(prefix, WILDCARD), Some(taint));
                        }
                    } else {
                        self.record_prop(name, &key, taint.clone());
                        if let Some(taint) = taint {
                            self.record_prop(name, &join_prop(prefix, WILDCARD), Some(taint));
                        }
                        self.record_literal_props_at(name, &key, &elem.expr, depth + 1);
                    }
                }
            }
            _ => {}
        }
    }
    /// Heap side effects of an assignment: member writes
    /// (`o.p = tainted`, `arr[0] = tainted`, `o.p += tainted`) and
    /// destructuring assignment (`({a} = taintedObj)`).
    pub(super) fn heap_assign(&mut self, assign: &AssignExpr) {
        match &assign.left {
            AssignTarget::Simple(SimpleAssignTarget::Member(m)) => {
                let Some((name, prop)) = member_root_prop(m) else {
                    return;
                };
                // Do not invent heap state for globals (`location.href`
                // writes are navigation sinks, not container writes) or
                // unbound roots.
                if matches!(
                    name.as_str(),
                    "location" | "document" | "window" | "self" | "history"
                ) || !self.is_bound(&name)
                {
                    return;
                }
                let right = self.classify(&assign.right);
                let state = match assign.op {
                    AssignOp::Assign => right,
                    AssignOp::AddAssign
                    | AssignOp::AndAssign
                    | AssignOp::OrAssign
                    | AssignOp::NullishAssign => {
                        let previous = self
                            .recorded_prop(&name, &prop)
                            .unwrap_or_else(|| self.lookup(&name));
                        Taint::union_opt(previous, right)
                    }
                    _ => None,
                };
                let is_wildcard = prop == WILDCARD;
                self.record_prop(&name, &prop, state.clone());
                if !is_wildcard {
                    if let Some(taint) = state {
                        self.record_prop(&name, WILDCARD, Some(taint));
                    }
                }
                // Nested literal written into a property: `o.p = {q: t}`.
                if assign.op == AssignOp::Assign {
                    self.record_literal_props_at(&name, &prop, &assign.right, 0);
                }
            }
            AssignTarget::Pat(pat) => {
                let pat = match pat {
                    swc_core::ecma::ast::AssignTargetPat::Object(object) => {
                        Pat::Object(object.clone())
                    }
                    swc_core::ecma::ast::AssignTargetPat::Array(array) => Pat::Array(array.clone()),
                    swc_core::ecma::ast::AssignTargetPat::Invalid(_) => return,
                };
                if assign.op == AssignOp::Assign {
                    self.bind_pattern(&pat, Some(&assign.right));
                }
            }
            AssignTarget::Simple(_) => {}
        }
    }

    /// Heap side effects of a call: `arr.push(tainted)`,
    /// `set.add(tainted)`, `map.set(k, tainted)`,
    /// `Object.assign(target, source)`.
    pub(super) fn heap_call(&mut self, call: &CallExpr) {
        let Callee::Expr(callee) = &call.callee else {
            return;
        };
        let Expr::Member(m) = &**callee else {
            return;
        };
        let Some(prop) = member_prop_name(m) else {
            return;
        };
        // Object.assign(target, ...sources)
        if prop == "assign"
            && crate::extractors::metadata::domsinks::ast::member_path(&m.obj).as_deref()
                == Some("Object")
        {
            if let Some(target) = call.args.first().filter(|arg| arg.spread.is_none()) {
                if let Expr::Ident(id) = &*target.expr {
                    let name = id.sym.as_ref().to_owned();
                    for source in call.args.iter().skip(1) {
                        if let Expr::Ident(src) = &*source.expr {
                            self.copy_props(src.sym.as_ref(), &name);
                        }
                        self.record_literal_props(&name, &source.expr);
                        if let Some(taint) = self.classify(&source.expr) {
                            self.record_prop(&name, WILDCARD, Some(taint));
                        }
                    }
                }
            }
            return;
        }
        let value_arg = match prop.as_str() {
            "push" | "unshift" | "add" => call.args.first(),
            "set" => call.args.get(1),
            _ => None,
        };
        let Some(value_arg) = value_arg.filter(|arg| arg.spread.is_none()) else {
            return;
        };
        let Some((name, _)) = member_root_prop(m) else {
            return;
        };
        if !self.is_bound(&name) {
            return;
        }
        if let Some(taint) = self.classify(&value_arg.expr) {
            self.record_prop(&name, WILDCARD, Some(taint));
        }
    }

    /// Seed the callback parameter of an iteration/promise method on a
    /// tainted receiver: `taintedArr.forEach(v => sink(v))`,
    /// `taintedPromise.then(v => sink(v))`.
    pub(super) fn seed_iteration_callback(&mut self, call: &CallExpr) {
        let Callee::Expr(callee) = &call.callee else {
            return;
        };
        let Expr::Member(m) = &**callee else {
            return;
        };
        let Some(prop) = member_prop_name(m) else {
            return;
        };
        if !matches!(
            prop.as_str(),
            "forEach"
                | "map"
                | "filter"
                | "find"
                | "findIndex"
                | "some"
                | "every"
                | "flatMap"
                | "then"
                | "catch"
        ) {
            return;
        }
        let taint = self.classify(&m.obj).or_else(|| {
            // `asyncFn(...).then(v => sink(v))`: seed from the summary.
            if let Expr::Call(inner) = &*m.obj {
                if let swc_core::ecma::ast::Callee::Expr(callee) = &inner.callee {
                    if let Some(function) = self.resolve_callable(callee) {
                        if function.is_async {
                            return self.summary_return_taint(&function, &inner.args, 0);
                        }
                    }
                }
            }
            None
        });
        if let Some(callback) = call.args.first().filter(|arg| arg.spread.is_none()) {
            if let Some(span) = fn_or_arrow_span(&callback.expr) {
                if let Some(taint) = taint {
                    self.seeded_params.insert(span, vec![(0, taint)]);
                }
                // Iteration over an element collection (PR3 #73):
                // `document.querySelectorAll('input').forEach(el =>
                // sink(el.value))` binds an element, not taint.
                // Promise methods are excluded: their parameter is
                // the resolved value.
                if !matches!(prop.as_str(), "then" | "catch")
                    && matches!(
                        self.element_kind_of(&m.obj),
                        Some(ElemKind::Collection | ElemKind::JQuery)
                    )
                {
                    self.seeded_element_params
                        .insert(span, vec![(0, ElemKind::Control)]);
                }
            }
        }
    }

    /// `delete o.p`: the property reads back undefined afterwards.
    pub(super) fn heap_delete(&mut self, expr: &Expr) {
        if let Expr::Member(m) = expr {
            if let Some((name, prop)) = member_root_prop(m) {
                if self.is_bound(&name) {
                    self.record_prop(&name, &prop, None);
                }
            }
        }
    }
}

fn join_prop(prefix: &str, key: &str) -> String {
    if prefix.is_empty() {
        key.to_owned()
    } else {
        format!("{prefix}.{key}")
    }
}

fn prop_name(key: &PropName) -> Option<String> {
    match key {
        PropName::Ident(id) => Some(id.sym.as_ref().to_owned()),
        PropName::Str(s) => Some(s.value.to_string_lossy().into_owned()),
        PropName::Num(n) => Some(format!("{}", n.value.trunc())),
        _ => None,
    }
}

/// Root binding name and property path of a member access:
/// `o.p` -> (`o`, `p`), `a.b.c` -> (`a`, `b.c`), `arr[0]` -> (`arr`, `0`),
/// `arr[i]` -> (`arr`, `*`), `o['p']` -> (`o`, `p`).
fn member_root_prop(m: &MemberExpr) -> Option<(String, String)> {
    fn walk(expr: &Expr, props: &mut Vec<String>) -> Option<String> {
        match expr {
            Expr::Member(member) => {
                let root = walk(&member.obj, props)?;
                props.push(member_prop_key(member));
                Some(root)
            }
            Expr::OptChain(chain) => match &*chain.base {
                swc_core::ecma::ast::OptChainBase::Member(member) => {
                    let root = walk(&member.obj, props)?;
                    props.push(member_prop_key(member));
                    Some(root)
                }
                swc_core::ecma::ast::OptChainBase::Call(_) => None,
            },
            Expr::Paren(p) => walk(&p.expr, props),
            Expr::Ident(id) => Some(id.sym.as_ref().to_owned()),
            _ => None,
        }
    }
    let mut props = Vec::new();
    let root = walk(&m.obj, &mut props)?;
    props.push(member_prop_key(m));
    Some((root, props.join(".")))
}
fn member_prop_key(m: &MemberExpr) -> String {
    if let Some(name) = member_prop_name(m) {
        return name;
    }
    if let swc_core::ecma::ast::MemberProp::Computed(computed) = &m.prop {
        if let Expr::Lit(Lit::Num(n)) = &*computed.expr {
            return format!("{}", n.value.trunc());
        }
    }
    WILDCARD.to_owned()
}
