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

use super::{ChainSegment, ElemKind, Taint, TaintVisitor, FORM_VALUE_ORIGIN};
use crate::extractors::metadata::domsinks::ast::{fn_or_arrow_span, member_prop_name};
use crate::extractors::metadata::domsinks::sources::Tier;
use swc_core::ecma::ast::{
    AssignExpr, AssignOp, AssignTarget, CallExpr, Callee, Expr, Lit, MemberExpr, ObjectPatProp,
    Pat, Prop, PropName, PropOrSpread, SimpleAssignTarget,
};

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

    /// Bind a destructuring pattern from an initializer expression:
    /// `const {p: x} = obj`, `const [a] = arr`, `({a} = obj)`.
    /// Precise when the initializer is a literal or a tracked container;
    /// otherwise every binding inherits the initializer's taint.
    /// Element bindings thread through too (PR3 #73):
    /// `const {value} = el` binds the form value,
    /// `const [el] = list` / `const {username} = form` bind elements,
    /// and every bound name gets an element verdict (tombstone when
    /// it is not an element) so destructuring overwrites invalidate.
    pub(super) fn bind_pattern(&mut self, pat: &Pat, init: Option<&Expr>) {
        let elem = init.and_then(|expr| self.element_kind_of(expr));
        self.bind_pattern_at(pat, init, None, elem, 0);
    }

    /// Bind a pattern whose value is a known element kind with no
    /// initializer expression (iteration parameter, `for…of` binding).
    pub(super) fn bind_pattern_element(&mut self, pat: &Pat, kind: ElemKind) {
        self.bind_pattern_at(pat, None, Some(None), Some(kind), 0);
    }

    #[allow(clippy::option_option, clippy::too_many_lines)] // exhaustive pattern forms
    fn bind_pattern_at(
        &mut self,
        pat: &Pat,
        init: Option<&Expr>,
        known: Option<Option<Taint>>,
        elem: Option<ElemKind>,
        depth: usize,
    ) {
        if depth > 16 {
            return;
        }
        match pat {
            Pat::Ident(bi) => {
                let name = bi.id.sym.as_ref();
                // An element binding is not taint, whatever the
                // initializer's selector argument carried.
                let taint = if elem.is_some() {
                    None
                } else {
                    match known {
                        Some(state) => state,
                        None => init.and_then(|expr| self.classify(expr)),
                    }
                };
                match taint {
                    Some(taint) => self.insert_taint(name.to_owned(), taint),
                    None => {
                        self.scopes
                            .last_mut()
                            .expect("scope exists")
                            .insert(name.to_owned(), None);
                    }
                }
                self.note_element_kind(name, elem);
                if let Some(init) = init {
                    if let Expr::Ident(id) = init {
                        self.copy_props(id.sym.as_ref(), name);
                    }
                    self.record_literal_props(name, init);
                }
            }
            Pat::Assign(assign) => {
                // `const {p = 'fallback'} = obj`: the default only applies
                // when the property is undefined; taint from either side.
                // An element kind survives only if the default is also
                // that element (or nullish): `const [el = {}] = []`
                // may bind the data object.
                let default_kind = self.element_kind_of(&assign.right);
                let elem = match (elem, default_kind) {
                    (Some(kind), Some(other)) => ElemKind::merge(Some(kind), Some(other)),
                    (Some(kind), None) if super::is_nullish(&assign.right) => Some(kind),
                    _ => None,
                };
                let from_init = match known {
                    Some(state) => state,
                    None => init.and_then(|expr| self.classify(expr)),
                };
                let merged = if elem.is_some() {
                    None
                } else {
                    Taint::union_opt(from_init, self.classify(&assign.right))
                };
                self.bind_pattern_at(&assign.left, None, Some(merged), elem, depth + 1);
            }
            Pat::Rest(rest) => {
                let taint = match known {
                    Some(state) => state,
                    None => init.and_then(|expr| self.classify(expr)),
                };
                self.bind_pattern_at(&rest.arg, None, Some(taint), elem, depth + 1);
            }
            Pat::Object(object) => {
                for prop in &object.props {
                    match prop {
                        ObjectPatProp::KeyValue(kv) => {
                            let key = prop_name(&kv.key);
                            let (state, child_elem) =
                                self.pattern_child(init, known.as_ref(), elem, key.as_deref());
                            self.bind_pattern_at(
                                &kv.value,
                                None,
                                Some(state),
                                child_elem,
                                depth + 1,
                            );
                        }
                        ObjectPatProp::Assign(assign) => {
                            let key = assign.key.id.sym.as_ref();
                            let (state, child_elem) =
                                self.pattern_child(init, known.as_ref(), elem, Some(key));
                            // Route through the Assign-pattern arm so a
                            // default value adjusts kind/taint alike.
                            let pat = match &assign.value {
                                Some(default) => Pat::Assign(swc_core::ecma::ast::AssignPat {
                                    span: assign.span,
                                    left: Box::new(Pat::Ident(assign.key.clone())),
                                    right: default.clone(),
                                }),
                                None => Pat::Ident(assign.key.clone()),
                            };
                            self.bind_pattern_at(&pat, None, Some(state), child_elem, depth + 1);
                        }
                        ObjectPatProp::Rest(rest) => {
                            // Object rest is a plain copy, not an
                            // element/collection binding.
                            let taint = match known.clone() {
                                Some(state) => state,
                                None => init.and_then(|expr| self.classify(expr)),
                            };
                            self.bind_pattern_at(&rest.arg, None, Some(taint), None, depth + 1);
                        }
                    }
                }
            }
            Pat::Array(array) => {
                for (index, elem_pat) in array.elems.iter().enumerate() {
                    let Some(elem_pat) = elem_pat else { continue };
                    let is_rest = matches!(elem_pat, Pat::Rest(_));
                    let child_elem = match (elem, is_rest) {
                        (Some(ElemKind::Collection | ElemKind::JQuery | ElemKind::Form), true) => {
                            Some(ElemKind::Collection)
                        }
                        (Some(ElemKind::Collection | ElemKind::JQuery | ElemKind::Form), false) => {
                            Some(ElemKind::Control)
                        }
                        _ => None,
                    };
                    let state = if child_elem.is_some() {
                        None
                    } else {
                        self.pattern_prop_state(init, known.as_ref(), Some(&index.to_string()))
                    };
                    self.bind_pattern_at(elem_pat, None, Some(state), child_elem, depth + 1);
                }
            }
            Pat::Expr(_) | Pat::Invalid(_) => {}
        }
    }

    /// State and element kind of one object-destructured property.
    /// `const {value} = el` is the form-value read itself;
    /// `const {username} = form` binds the field element;
    /// `const {elements} = form` binds the collection.
    #[allow(clippy::option_option)]
    fn pattern_child(
        &self,
        init: Option<&Expr>,
        known: Option<&Option<Taint>>,
        elem: Option<ElemKind>,
        key: Option<&str>,
    ) -> (Option<Taint>, Option<ElemKind>) {
        if let (Some(ElemKind::Control), Some("value")) = (elem, key) {
            return (
                Some(Taint::direct(
                    FORM_VALUE_ORIGIN.to_owned(),
                    Tier::Conditional,
                )),
                None,
            );
        }
        let child_elem = match (elem, key) {
            (Some(kind), Some(key)) => {
                Self::element_segment_kind(kind, &ChainSegment::Prop(key.to_owned()))
            }
            _ => None,
        };
        if child_elem.is_some() {
            return (None, child_elem);
        }
        (self.pattern_prop_state(init, known, key), None)
    }

    /// State of one destructured property: exact literal/recorded state if
    /// known, else the container's overall taint.
    fn pattern_prop_state(
        &self,
        init: Option<&Expr>,
        known: Option<&Option<Taint>>,
        key: Option<&str>,
    ) -> Option<Taint> {
        if let (Some(init), Some(key)) = (init, key) {
            match init {
                Expr::Object(object) => {
                    for prop in &object.props {
                        if let PropOrSpread::Prop(prop) = prop {
                            if let Prop::KeyValue(kv) = &**prop {
                                if prop_name(&kv.key).as_deref() == Some(key) {
                                    return self.classify(&kv.value);
                                }
                            }
                            if let Prop::Shorthand(id) = &**prop {
                                if id.sym.as_ref() == key {
                                    return self.lookup(key);
                                }
                            }
                        }
                    }
                    // Missing property of a literal: undefined (clean),
                    // unless a spread may provide it.
                    let has_spread = object
                        .props
                        .iter()
                        .any(|prop| matches!(prop, PropOrSpread::Spread(_)));
                    if !has_spread {
                        return None;
                    }
                }
                Expr::Array(array) => {
                    if let Ok(index) = key.parse::<usize>() {
                        if let Some(Some(elem)) = array.elems.get(index) {
                            return self.classify(&elem.expr);
                        }
                        if array
                            .elems
                            .iter()
                            .all(|elem| elem.as_ref().is_none_or(|elem| elem.spread.is_none()))
                        {
                            return None;
                        }
                    }
                }
                Expr::Ident(id) => {
                    if let Some(state) = self.recorded_prop(id.sym.as_ref(), key) {
                        return state;
                    }
                    if let Some(state) = self.recorded_prop(id.sym.as_ref(), WILDCARD) {
                        return state;
                    }
                }
                _ => {}
            }
        }
        match known {
            Some(state) => state.clone(),
            None => init.and_then(|expr| self.classify(expr)),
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
