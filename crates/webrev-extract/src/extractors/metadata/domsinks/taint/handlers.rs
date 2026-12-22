//! `message` handler registration and parameter seeding, including the
//! strong origin-guard exemption.

use super::super::ast::{fn_or_arrow_span, member_prop_name};
use super::origin::{is_negated_origin_check, stmt_exits};
use super::{is_form_event_name, receiver_is_jquery, string_arg, TaintVisitor};
use std::collections::BTreeMap;
use swc_core::ecma::ast::{
    AssignExpr, AssignTarget, CallExpr, Callee, Expr, Lit, SimpleAssignTarget,
};

impl TaintVisitor {
    /// Seed the first parameter of a `message` handler (`event.data`) or
    /// of a seeded iteration/promise callback as tainted.
    pub(in super::super) fn seed_handler_param(
        &mut self,
        first_param: Option<String>,
        is_handler: bool,
        span: (usize, usize),
    ) {
        if let Some(name) = first_param {
            if is_handler {
                self.insert_var(name, "event.data".to_owned());
            } else if let Some(taint) = self
                .seeded_params
                .get(&span)
                .and_then(|seeds| seeds.iter().find(|(index, _)| *index == 0))
                .map(|(_, taint)| taint.clone())
            {
                self.insert_taint(name, taint);
            }
        }
    }

    /// Seed every parameter that has a recorded taint (IIFE arguments,
    /// iteration callbacks) by position.
    pub(in super::super) fn seed_params_for(
        &mut self,
        span: (usize, usize),
        params: &[swc_core::ecma::ast::Pat],
    ) {
        if let Some(seeds) = self.seeded_params.get(&span).cloned() {
            for (index, taint) in seeds {
                if let Some(pat) = params.get(index) {
                    for name in super::super::ast::pat_bound_names(pat) {
                        self.insert_taint(name, taint.clone());
                    }
                }
            }
        }
        // Element parameters (PR3 #73): iteration callbacks over a
        // collection and IIFEs handed an element. The parameter is
        // an element binding, not taint.
        if let Some(seeds) = self.seeded_element_params.get(&span).cloned() {
            for (index, kind) in seeds {
                if let Some(pat) = params.get(index) {
                    self.bind_pattern_element(pat, kind);
                }
            }
        }
    }

    /// Does this handler body start with a strong origin guard with an
    /// early exit (`if (e.origin !== 'https://ok') return;`,
    /// `if (!ALLOWED.includes(e.origin)) return;`)? Only then is
    /// `event.data` treated as coming from a trusted origin and not
    /// seeded. Weak checks (`startsWith`, `includes` on the origin
    /// string, regexes, substring searches) are bypassable
    /// (`https://ok.evil.com` passes `startsWith('https://ok')`) and
    /// never count as a guard; neither does a check without an exit, or
    /// one buried after other statements.
    pub(in super::super) fn origin_guarded(
        body: &[swc_core::ecma::ast::Stmt],
        param: Option<&str>,
    ) -> bool {
        let Some(param) = param else {
            return false;
        };
        body.iter().take(3).any(|statement| {
            let swc_core::ecma::ast::Stmt::If(if_stmt) = statement else {
                return false;
            };
            is_negated_origin_check(&if_stmt.test, param) && stmt_exits(&if_stmt.cons)
        })
    }

    /// Seed a destructured first parameter of a `message` handler:
    /// `({data}) => ...` binds `data` as `event.data`; other properties
    /// (`origin`, `source`, ...) are not attacker text.
    pub(in super::super) fn seed_handler_pattern(
        &mut self,
        pat: &swc_core::ecma::ast::Pat,
        is_handler: bool,
    ) {
        if !is_handler {
            return;
        }
        if let swc_core::ecma::ast::Pat::Object(object) = pat {
            for prop in &object.props {
                if let swc_core::ecma::ast::ObjectPatProp::Assign(assign) = prop {
                    if assign.key.id.sym.as_ref() == "data" {
                        self.insert_var(assign.key.id.sym.to_string(), "event.data".to_owned());
                    }
                }
                if let swc_core::ecma::ast::ObjectPatProp::KeyValue(kv) = prop {
                    let is_data = match &kv.key {
                        swc_core::ecma::ast::PropName::Ident(id) => id.sym.as_ref() == "data",
                        swc_core::ecma::ast::PropName::Str(s) => {
                            s.value.to_string_lossy() == "data"
                        }
                        _ => false,
                    };
                    if is_data {
                        if let swc_core::ecma::ast::Pat::Ident(bi) = &*kv.value {
                            self.insert_var(bi.id.sym.to_string(), "event.data".to_owned());
                        }
                    }
                }
            }
        }
    }

    /// Body span of a named registry callable referenced as a value
    /// (`addEventListener('message', onMsg)`, `handlers.onMsg`).
    pub(in super::super) fn named_callable_span(&self, expr: &Expr) -> Option<(usize, usize)> {
        let path = super::super::ast::member_path(expr)?;
        self.registry_spans.get(&path).copied()
    }

    /// Pre-scan a module for named handler registrations
    /// (`addEventListener('message', onMsg)`, `onmessage = h.onMsg`,
    /// and the form events `submit`/`input`/`change`, #72) so the
    /// handler body is seeded even when the declaration is visited
    /// before the registration statement.
    pub(in super::super) fn prescan_message_handlers(
        &mut self,
        module: &swc_core::ecma::ast::Module,
    ) {
        use swc_core::ecma::visit::{Visit, VisitWith};
        struct Scan<'a> {
            spans: &'a BTreeMap<String, (usize, usize)>,
            found: Vec<(usize, usize)>,
            found_form: Vec<(usize, usize)>,
        }
        impl Scan<'_> {
            fn record(&mut self, handler: &Expr, form: bool) {
                if let Some(path) = super::super::ast::member_path(handler) {
                    if let Some(span) = self.spans.get(&path) {
                        if form {
                            self.found_form.push(*span);
                        } else {
                            self.found.push(*span);
                        }
                    }
                }
            }
        }
        impl Visit for Scan<'_> {
            fn visit_call_expr(&mut self, call: &CallExpr) {
                let is_listener = match &call.callee {
                    Callee::Expr(callee) => match &**callee {
                        Expr::Member(m) => {
                            member_prop_name(m).as_deref() == Some("addEventListener")
                        }
                        Expr::Ident(id) => id.sym.as_ref() == "addEventListener",
                        _ => false,
                    },
                    _ => false,
                };
                if is_listener {
                    if let Some(event) = string_arg(call, 0) {
                        if let Some(handler) = call.args.get(1) {
                            if event == "message" {
                                self.record(&handler.expr, false);
                            } else if is_form_event_name(&event) {
                                self.record(&handler.expr, true);
                            }
                        }
                    }
                }
                // jQuery form-event registration with a named handler:
                // `$('#f').on('submit', onSubmit)`, `.submit(onSubmit)`.
                if let Callee::Expr(callee) = &call.callee {
                    if let Expr::Member(m) = &**callee {
                        if receiver_is_jquery(&m.obj) {
                            match member_prop_name(m).as_deref() {
                                Some("on" | "bind")
                                    if string_arg(call, 0)
                                        .is_some_and(|event| is_form_event_name(&event)) =>
                                {
                                    if let Some(handler) = call.args.get(1) {
                                        self.record(&handler.expr, true);
                                    }
                                }
                                Some("submit" | "change") => {
                                    if let Some(handler) = call.args.first() {
                                        self.record(&handler.expr, true);
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
                call.visit_children_with(self);
            }
            fn visit_assign_expr(&mut self, assign: &AssignExpr) {
                let is_onmessage = match &assign.left {
                    AssignTarget::Simple(SimpleAssignTarget::Member(m)) => {
                        member_prop_name(m).as_deref() == Some("onmessage")
                    }
                    AssignTarget::Simple(SimpleAssignTarget::Ident(bi)) => {
                        bi.id.sym.as_ref() == "onmessage"
                    }
                    _ => false,
                };
                if is_onmessage {
                    self.record(&assign.right, false);
                }
                let is_on_form_event = match &assign.left {
                    AssignTarget::Simple(SimpleAssignTarget::Member(m)) => matches!(
                        member_prop_name(m).as_deref(),
                        Some("onsubmit" | "oninput" | "onchange")
                    ),
                    _ => false,
                };
                if is_on_form_event {
                    self.record(&assign.right, true);
                }
                assign.visit_children_with(self);
            }
        }
        let mut scan = Scan {
            spans: &self.registry_spans,
            found: Vec::new(),
            found_form: Vec::new(),
        };
        module.visit_with(&mut scan);
        self.handler_spans.extend(scan.found);
        self.form_handler_spans.extend(scan.found_form);
    }

    /// Register a `message` handler assigned via `onmessage = fn`.
    pub(in super::super) fn register_onmessage(&mut self, assign: &AssignExpr) {
        let is_onmessage = match &assign.left {
            AssignTarget::Simple(SimpleAssignTarget::Member(m)) => {
                member_prop_name(m).as_deref() == Some("onmessage")
            }
            AssignTarget::Simple(SimpleAssignTarget::Ident(bi)) => {
                bi.id.sym.as_ref() == "onmessage"
            }
            _ => false,
        };
        if is_onmessage {
            if let Some(span) =
                fn_or_arrow_span(&assign.right).or_else(|| self.named_callable_span(&assign.right))
            {
                self.handler_spans.insert(span);
            }
        }
    }

    /// Register a `message` handler passed to `addEventListener('message', fn)`.
    pub(in super::super) fn register_addeventlistener(&mut self, call: &CallExpr) {
        let Callee::Expr(callee) = &call.callee else {
            return;
        };
        let is_add_event_listener = match &**callee {
            Expr::Member(m) => member_prop_name(m).as_deref() == Some("addEventListener"),
            Expr::Ident(id) => id.sym.as_ref() == "addEventListener",
            _ => false,
        };
        if !is_add_event_listener {
            return;
        }
        let Some(first) = call.args.first() else {
            return;
        };
        if first.spread.is_some() {
            return;
        }
        let Expr::Lit(Lit::Str(s)) = &*first.expr else {
            return;
        };
        if &*s.value.to_string_lossy() != "message" {
            return;
        }
        if let Some(handler) = call.args.get(1) {
            if let Some(span) =
                fn_or_arrow_span(&handler.expr).or_else(|| self.named_callable_span(&handler.expr))
            {
                self.handler_spans.insert(span);
            }
        }
    }

    /// Register a form-event handler assigned via
    /// `onsubmit`/`oninput`/`onchange = fn` (#72).
    pub(in super::super) fn register_on_form_event(&mut self, assign: &AssignExpr) {
        let is_on_form_event = match &assign.left {
            AssignTarget::Simple(SimpleAssignTarget::Member(m)) => matches!(
                member_prop_name(m).as_deref(),
                Some("onsubmit" | "oninput" | "onchange")
            ),
            _ => false,
        };
        if is_on_form_event {
            if let Some(span) =
                fn_or_arrow_span(&assign.right).or_else(|| self.named_callable_span(&assign.right))
            {
                self.form_handler_spans.insert(span);
            }
        }
    }

    /// Register a form-event handler passed to
    /// `addEventListener('submit'|'input'|'change', fn)` or a jQuery
    /// `.on('submit', fn)` / `.submit(fn)` / `.change(fn)` (#72).
    pub(in super::super) fn register_form_handler(&mut self, call: &CallExpr) {
        let Callee::Expr(callee) = &call.callee else {
            return;
        };
        let handler = match &**callee {
            Expr::Member(m) if member_prop_name(m).as_deref() == Some("addEventListener") => {
                string_arg(call, 0)
                    .is_some_and(|event| is_form_event_name(&event))
                    .then(|| call.args.get(1))
                    .flatten()
            }
            Expr::Ident(id) if id.sym.as_ref() == "addEventListener" => string_arg(call, 0)
                .is_some_and(|event| is_form_event_name(&event))
                .then(|| call.args.get(1))
                .flatten(),
            Expr::Member(m) if receiver_is_jquery(&m.obj) => match member_prop_name(m).as_deref() {
                Some("on" | "bind") => string_arg(call, 0)
                    .is_some_and(|event| is_form_event_name(&event))
                    .then(|| call.args.get(1))
                    .flatten(),
                Some("submit" | "change") => call.args.first(),
                _ => None,
            },
            _ => None,
        };
        if let Some(handler) = handler {
            if let Some(span) =
                fn_or_arrow_span(&handler.expr).or_else(|| self.named_callable_span(&handler.expr))
            {
                self.form_handler_spans.insert(span);
            }
        }
    }
}
