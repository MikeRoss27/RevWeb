//! Destructuring-pattern binding for the heap model (see [`super`]).

use super::super::{ChainSegment, ElemKind, Taint, TaintVisitor, FORM_VALUE_ORIGIN};
use super::{prop_name, WILDCARD};
use crate::extractors::metadata::domsinks::sources::Tier;
use swc_core::ecma::ast::{Expr, ObjectPatProp, Pat, Prop, PropOrSpread};

impl TaintVisitor {
    /// Bind a destructuring pattern from an initializer expression:
    /// `const {p: x} = obj`, `const [a] = arr`, `({a} = obj)`.
    /// Precise when the initializer is a literal or a tracked container;
    /// otherwise every binding inherits the initializer's taint.
    /// Element bindings thread through too (PR3 #73):
    /// `const {value} = el` binds the form value,
    /// `const [el] = list` / `const {username} = form` bind elements,
    /// and every bound name gets an element verdict (tombstone when
    /// it is not an element) so destructuring overwrites invalidate.
    pub(in super::super) fn bind_pattern(&mut self, pat: &Pat, init: Option<&Expr>) {
        let elem = init.and_then(|expr| self.element_kind_of(expr));
        self.bind_pattern_at(pat, init, None, elem, 0);
    }

    /// Bind a pattern whose value is a known element kind with no
    /// initializer expression (iteration parameter, `for…of` binding).
    pub(in super::super) fn bind_pattern_element(&mut self, pat: &Pat, kind: ElemKind) {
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
                    (Some(kind), None) if super::super::is_nullish(&assign.right) => Some(kind),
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
}
