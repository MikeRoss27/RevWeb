//! Destructuring-pattern binding for the heap model (see [`super`]).

use super::super::{Taint, TaintVisitor};
use super::{prop_name, WILDCARD};
use swc_core::ecma::ast::{Expr, ObjectPatProp, Pat, Prop, PropOrSpread};

impl TaintVisitor {
    /// Bind a destructuring pattern from an initializer expression:
    /// `const {p: x} = obj`, `const [a] = arr`, `({a} = obj)`.
    /// Precise when the initializer is a literal or a tracked container;
    /// otherwise every binding inherits the initializer's taint.
    pub(in super::super) fn bind_pattern(&mut self, pat: &Pat, init: Option<&Expr>) {
        self.bind_pattern_at(pat, init, None, 0);
    }

    #[allow(clippy::option_option)]
    fn bind_pattern_at(
        &mut self,
        pat: &Pat,
        init: Option<&Expr>,
        known: Option<Option<Taint>>,
        depth: usize,
    ) {
        if depth > 16 {
            return;
        }
        match pat {
            Pat::Ident(bi) => {
                let taint = match known {
                    Some(state) => state,
                    None => init.and_then(|expr| self.classify(expr)),
                };
                match taint {
                    Some(taint) => self.insert_taint(bi.id.sym.to_string(), taint),
                    None => {
                        self.scopes
                            .last_mut()
                            .expect("scope exists")
                            .insert(bi.id.sym.to_string(), None);
                    }
                }
                if let Some(init) = init {
                    if let Expr::Ident(id) = init {
                        self.copy_props(id.sym.as_ref(), bi.id.sym.as_ref());
                    }
                    self.record_literal_props(bi.id.sym.as_ref(), init);
                }
            }
            Pat::Assign(assign) => {
                // `const {p = 'fallback'} = obj`: the default only applies
                // when the property is undefined; taint from either side.
                let from_init = match known {
                    Some(state) => state,
                    None => init.and_then(|expr| self.classify(expr)),
                };
                let merged = Taint::union_opt(from_init, self.classify(&assign.right));
                self.bind_pattern_at(&assign.left, None, Some(merged), depth + 1);
            }
            Pat::Rest(rest) => {
                let taint = match known {
                    Some(state) => state,
                    None => init.and_then(|expr| self.classify(expr)),
                };
                self.bind_pattern_at(&rest.arg, None, Some(taint), depth + 1);
            }
            Pat::Object(object) => {
                for prop in &object.props {
                    match prop {
                        ObjectPatProp::KeyValue(kv) => {
                            let key = prop_name(&kv.key);
                            let state =
                                self.pattern_prop_state(init, known.as_ref(), key.as_deref());
                            self.bind_pattern_at(&kv.value, None, Some(state), depth + 1);
                        }
                        ObjectPatProp::Assign(assign) => {
                            let key = assign.key.id.sym.as_ref();
                            let state = self.pattern_prop_state(init, known.as_ref(), Some(key));
                            let default = assign
                                .value
                                .as_deref()
                                .and_then(|value| self.classify(value));
                            let merged = Taint::union_opt(state, default);
                            self.bind_pattern_at(
                                &Pat::Ident(assign.key.clone()),
                                None,
                                Some(merged),
                                depth + 1,
                            );
                        }
                        ObjectPatProp::Rest(rest) => {
                            let taint = match known.clone() {
                                Some(state) => state,
                                None => init.and_then(|expr| self.classify(expr)),
                            };
                            self.bind_pattern_at(&rest.arg, None, Some(taint), depth + 1);
                        }
                    }
                }
            }
            Pat::Array(array) => {
                for (index, elem) in array.elems.iter().enumerate() {
                    let Some(elem) = elem else { continue };
                    let state =
                        self.pattern_prop_state(init, known.as_ref(), Some(&index.to_string()));
                    self.bind_pattern_at(elem, None, Some(state), depth + 1);
                }
            }
            Pat::Expr(_) | Pat::Invalid(_) => {}
        }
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
}
