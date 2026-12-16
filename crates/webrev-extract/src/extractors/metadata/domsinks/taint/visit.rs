// crates/webrev-extract/src/extractors/metadata/domsinks/taint/visit.rs
//! swc [`Visit`] traversal driving the [`TaintVisitor`] flow rules.

use super::{FnFrame, SinkContext, TaintVisitor};
use crate::extractors::metadata::domsinks::ast::{
    assigned_identifiers, pat_bound_names, pat_ident_name, span_tuple,
};
use std::collections::BTreeMap;
use swc_core::common::Spanned;
use swc_core::ecma::ast::{
    ArrowExpr, AssignExpr, CallExpr, Callee, Decl, Expr, Function, KeyValueProp, Lit, NewExpr, Pat,
    PropName, Stmt, UnaryOp, VarDeclarator,
};
use swc_core::ecma::visit::{Visit, VisitWith};

/// Event parameter of a form-event handler: `(name, is_target)` where
/// `is_target` marks a destructured `({target})` / `({target: el})`
/// binding, which *is* the control rather than the event.
fn form_event_param(pat: Option<&Pat>) -> Option<(String, bool)> {
    match pat {
        Some(Pat::Ident(bi)) => Some((bi.id.sym.to_string(), false)),
        Some(Pat::Object(object)) => object.props.iter().find_map(|prop| match prop {
            swc_core::ecma::ast::ObjectPatProp::Assign(assign)
                if assign.key.id.sym.as_ref() == "target" =>
            {
                Some((assign.key.id.sym.to_string(), true))
            }
            swc_core::ecma::ast::ObjectPatProp::KeyValue(kv) => {
                let is_target = match &kv.key {
                    PropName::Ident(id) => id.sym.as_ref() == "target",
                    PropName::Str(s) => s.value.to_string_lossy() == "target",
                    _ => false,
                };
                if is_target {
                    pat_ident_name(&kv.value).map(|name| (name, true))
                } else {
                    None
                }
            }
            _ => None,
        }),
        _ => None,
    }
}

impl Visit for TaintVisitor {
    /// Depth bound (defence in depth behind the lexical estimate in
    /// `js_parse`): stop descending past `MAX_AST_DEPTH` instead of
    /// recursing until the stack overflows on a hostile AST.
    fn visit_expr(&mut self, expr: &Expr) {
        if self.visit_depth >= crate::js_parse::MAX_AST_DEPTH {
            return;
        }
        self.visit_depth += 1;
        expr.visit_children_with(self);
        self.visit_depth -= 1;
    }

    fn visit_stmt(&mut self, statement: &Stmt) {
        if self.visit_depth >= crate::js_parse::MAX_AST_DEPTH {
            return;
        }
        self.visit_depth += 1;
        statement.visit_children_with(self);
        self.visit_depth -= 1;
    }

    fn visit_if_stmt(&mut self, statement: &swc_core::ecma::ast::IfStmt) {
        if self.module_calls_only {
            if let Expr::Lit(Lit::Bool(test)) = &*statement.test {
                if test.value {
                    statement.cons.visit_with(self);
                } else if let Some(alternate) = &statement.alt {
                    alternate.visit_with(self);
                }
                return;
            }
        }
        statement.visit_children_with(self);
    }

    fn visit_cond_expr(&mut self, expression: &swc_core::ecma::ast::CondExpr) {
        if self.module_calls_only {
            if let Expr::Lit(Lit::Bool(test)) = &*expression.test {
                if test.value {
                    expression.cons.visit_with(self);
                } else {
                    expression.alt.visit_with(self);
                }
                return;
            }
        }
        expression.visit_children_with(self);
    }

    fn visit_update_expr(&mut self, update: &swc_core::ecma::ast::UpdateExpr) {
        if let Expr::Ident(id) = &*update.arg {
            self.forget_callable(id.sym.as_ref());
            self.clear_var(id.sym.as_ref());
            // `el++` yields a number, not the element (#73).
            self.note_element_kind(id.sym.as_ref(), None);
        }
        update.visit_children_with(self);
    }

    fn visit_block_stmt(&mut self, block: &swc_core::ecma::ast::BlockStmt) {
        if !self.module_calls_only {
            block.visit_children_with(self);
            return;
        }
        let mut bindings = BTreeMap::new();
        for statement in &block.stmts {
            match statement {
                swc_core::ecma::ast::Stmt::Decl(swc_core::ecma::ast::Decl::Var(var)) => {
                    for decl in &var.decls {
                        for name in pat_bound_names(&decl.name) {
                            bindings.insert(name, None);
                        }
                    }
                }
                swc_core::ecma::ast::Stmt::Decl(swc_core::ecma::ast::Decl::Fn(function)) => {
                    bindings.insert(function.ident.sym.to_string(), None);
                }
                _ => {}
            }
        }
        self.scopes.push(bindings);
        block.visit_children_with(self);
        self.scopes.pop();
    }

    fn visit_assign_expr(&mut self, assign: &AssignExpr) {
        for name in assigned_identifiers(&assign.left) {
            self.forget_callable(&name);
        }
        self.assign_sink(assign);
        self.register_onmessage(assign);
        self.register_on_form_event(assign);
        self.assign_var(assign);
        self.heap_assign(assign);
        assign.visit_children_with(self);
    }

    fn visit_unary_expr(&mut self, unary: &swc_core::ecma::ast::UnaryExpr) {
        if unary.op == UnaryOp::Delete {
            self.heap_delete(&unary.arg);
        }
        unary.visit_children_with(self);
    }

    fn visit_call_expr(&mut self, call: &CallExpr) {
        // Register handlers before descending so the handler body sees its
        // parameter as tainted.
        self.register_addeventlistener(call);
        self.register_form_handler(call);
        // Immediately-invoked function/arrow literal: seed each
        // parameter with its argument's taint before descending.
        if let Callee::Expr(callee) = &call.callee {
            if let Some(span) = crate::extractors::metadata::domsinks::ast::fn_or_arrow_span(callee)
            {
                let seeds: Vec<(usize, super::Taint)> = call
                    .args
                    .iter()
                    .enumerate()
                    .filter(|(_, arg)| arg.spread.is_none())
                    .filter_map(|(index, arg)| self.classify(&arg.expr).map(|taint| (index, taint)))
                    .collect();
                if !seeds.is_empty() {
                    self.seeded_params.insert(span, seeds);
                }
                // IIFE handed an element/collection argument binds
                // an element parameter, not taint (#73).
                let element_seeds: Vec<(usize, super::ElemKind)> = call
                    .args
                    .iter()
                    .enumerate()
                    .filter(|(_, arg)| arg.spread.is_none())
                    .filter_map(|(index, arg)| {
                        self.element_kind_of(&arg.expr).map(|kind| (index, kind))
                    })
                    .collect();
                if !element_seeds.is_empty() {
                    self.seeded_element_params.insert(span, element_seeds);
                }
            }
        }
        self.seed_iteration_callback(call);
        self.call_sink(call);
        self.heap_call(call);
        call.visit_children_with(self);
    }

    fn visit_new_expr(&mut self, new_expr: &NewExpr) {
        // Summarized constructor (TECH-4): `new Widget(location.hash)`
        // whose constructor sinks its parameter.
        if let Some(function) = self.resolve_callable(&new_expr.callee) {
            if let Some(args) = &new_expr.args {
                let args = &super::expanded_args(args);
                if args.iter().all(|arg| arg.spread.is_none()) {
                    for (index, suffix, sink, context) in &function.sinks {
                        if let Some(arg) = args.get(*index) {
                            if let Some(taint) = self.classify(&arg.expr) {
                                self.trace_ctx(
                                    super::Taint {
                                        origin: format!("{}{suffix}", taint.origin),
                                        direct: false,
                                        ambiguous: taint.ambiguous || function.ambiguous,
                                        ..taint
                                    },
                                    sink,
                                    new_expr.span(),
                                    *context,
                                );
                            }
                        }
                    }
                }
            }
        }
        if let Expr::Ident(id) = &*new_expr.callee {
            if id.sym.as_ref() == "Function" && !self.is_bound("Function") {
                if let Some(taint) = new_expr
                    .args
                    .as_deref()
                    .and_then(|args| self.first_tainted_arg(args, 0))
                {
                    self.trace(taint, "new Function", new_expr.span());
                }
            }
        }
        new_expr.visit_children_with(self);
    }

    fn visit_var_declarator(&mut self, decl: &VarDeclarator) {
        for name in pat_bound_names(&decl.name) {
            self.forget_callable(&name);
        }
        if let Pat::Ident(bi) = &decl.name {
            // An element binding carries no taint itself (#73).
            let origin = decl.init.as_ref().and_then(|init| {
                if self.element_kind_of(init).is_some() {
                    None
                } else {
                    self.classify(init)
                }
            });
            self.scopes
                .last_mut()
                .expect("scope exists")
                .insert(bi.id.sym.to_string(), origin);
            if let Some(init) = &decl.init {
                if let Expr::Ident(id) = &**init {
                    self.copy_props(id.sym.as_ref(), bi.id.sym.as_ref());
                }
                self.record_literal_props(bi.id.sym.as_ref(), init);
                self.note_regex_binding(bi.id.sym.as_ref(), init);
                self.note_formdata_binding(bi.id.sym.as_ref(), init);
                self.note_element_binding(bi.id.sym.as_ref(), init);
            } else {
                // `let el;` shadows any outer element binding until
                // an assignment gives it a verdict (#73).
                self.note_element_kind(bi.id.sym.as_ref(), None);
            }
        } else {
            for name in pat_bound_names(&decl.name) {
                self.scopes
                    .last_mut()
                    .expect("scope exists")
                    .insert(name, None);
            }
            self.bind_pattern(&decl.name, decl.init.as_deref());
        }
        decl.visit_children_with(self);
    }

    /// `for (const el of document.querySelectorAll('input')) …`:
    /// the loop binding is an element (PR3 #73), scoped to the loop.
    /// Other iterables keep the generic traversal.
    fn visit_for_of_stmt(&mut self, statement: &swc_core::ecma::ast::ForOfStmt) {
        let kind = self.element_kind_of(&statement.right);
        if !matches!(
            kind,
            Some(super::ElemKind::Collection | super::ElemKind::JQuery | super::ElemKind::Form)
        ) {
            statement.visit_children_with(self);
            return;
        }
        statement.right.visit_with(self);
        self.scopes.push(BTreeMap::new());
        match &statement.left {
            swc_core::ecma::ast::ForHead::VarDecl(var) => {
                for decl in &var.decls {
                    self.bind_pattern_element(&decl.name, super::ElemKind::Control);
                }
            }
            swc_core::ecma::ast::ForHead::Pat(pat) => {
                self.bind_pattern_element(pat, super::ElemKind::Control);
            }
            swc_core::ecma::ast::ForHead::UsingDecl(using) => {
                for decl in &using.decls {
                    self.bind_pattern_element(&decl.name, super::ElemKind::Control);
                }
            }
        }
        statement.body.visit_with(self);
        self.scopes.pop();
    }

    fn visit_key_value_prop(&mut self, prop: &KeyValueProp) {
        let key = match &prop.key {
            PropName::Ident(id) => Some(id.sym.as_ref().to_owned()),
            PropName::Str(s) => Some(s.value.to_string_lossy().into_owned()),
            _ => None,
        };
        if key.as_deref() == Some("__html") {
            if let Some(taint) = self.classify(&prop.value) {
                self.trace_ctx(
                    taint,
                    "dangerouslySetInnerHTML",
                    prop.value.span(),
                    SinkContext::Html,
                );
            }
        }
        prop.value.visit_children_with(self);
    }

    fn visit_function(&mut self, f: &Function) {
        if self.module_calls_only {
            return;
        }
        let is_handler = self.handler_spans.contains(&span_tuple(f.span()));
        self.scopes.push(BTreeMap::new());
        for param in &f.params {
            for name in pat_bound_names(&param.pat) {
                self.scopes
                    .last_mut()
                    .expect("scope exists")
                    .insert(name, None);
            }
        }
        // A nested declaration hides an outer function of the same name, so a
        // call inside this body is not attributed to the outer summary.
        for statement in f.body.iter().flat_map(|body| &body.stmts) {
            if let Stmt::Decl(Decl::Fn(inner)) = statement {
                self.scopes
                    .last_mut()
                    .expect("scope exists")
                    .entry(inner.ident.sym.to_string())
                    .or_insert(None);
            }
        }
        let is_form_handler = self.form_handler_spans.contains(&span_tuple(f.span()));
        self.fn_frames.push(FnFrame {
            bound: f
                .params
                .iter()
                .flat_map(|param| pat_bound_names(&param.pat))
                .collect(),
            arguments: super::ArgumentsKind::Plain {
                origins: Vec::new(),
                unverified: self.unverified_spans.contains(&span_tuple(f.span())),
            },
            event_param: is_form_handler
                .then(|| form_event_param(f.params.first().map(|p| &p.pat)))
                .flatten(),
            is_form_handler,
            this_is_component: self
                .component_class_method_spans
                .contains(&span_tuple(f.span())),
        });
        // Unverified-caller parameters seed first (PR3 #76), so a
        // stronger component/handler/argument label for the same
        // parameter wins over the `Low` candidate label.
        let pats: Vec<Pat> = f.params.iter().map(|param| param.pat.clone()).collect();
        self.seed_unverified_params(span_tuple(f.span()), &pats);
        // Component props seed before IIFE/iteration seeds, so an
        // actual tainted argument origin wins over the candidate
        // label when both apply (PR3 #74).
        if self.component_spans.contains(&span_tuple(f.span())) {
            self.seed_component_param(f.params.first().map(|p| &p.pat));
        }
        let first_param = f.params.first().and_then(|p| pat_ident_name(&p.pat));
        let guarded = is_handler
            && f.body
                .as_ref()
                .is_some_and(|body| Self::origin_guarded(&body.stmts, first_param.as_deref()));
        self.seed_handler_param(first_param, is_handler && !guarded, span_tuple(f.span()));
        self.seed_params_for(span_tuple(f.span()), &pats);
        if let Some(first) = f.params.first() {
            self.seed_handler_pattern(&first.pat, is_handler);
        }
        // `arguments[i]` reads parameter `i` (PR3 #75), with
        // whatever taint the parameter was seeded with above.
        let arguments_origins: Vec<Option<String>> = pats
            .iter()
            .map(|pat| {
                pat_bound_names(pat)
                    .iter()
                    .find_map(|name| self.lookup(name))
                    .map(|taint| taint.origin)
            })
            .collect();
        if let Some(frame) = self.fn_frames.last_mut() {
            if let super::ArgumentsKind::Plain { origins, .. } = &mut frame.arguments {
                *origins = arguments_origins;
            }
        }
        f.visit_children_with(self);
        self.fn_frames.pop();
        self.scopes.pop();
    }

    /// Component-class constructor (PR3 #74): `this.props.*` seeds
    /// and a `props`/destructured first parameter carries the
    /// candidate taint, like a component function's.
    fn visit_constructor(&mut self, constructor: &swc_core::ecma::ast::Constructor) {
        if self.module_calls_only {
            return;
        }
        let is_component = self
            .component_class_method_spans
            .contains(&span_tuple(constructor.span()));
        self.scopes.push(BTreeMap::new());
        let mut bound = Vec::new();
        for param in &constructor.params {
            if let swc_core::ecma::ast::ParamOrTsParamProp::Param(param) = param {
                for name in pat_bound_names(&param.pat) {
                    bound.push(name.clone());
                    self.scopes
                        .last_mut()
                        .expect("scope exists")
                        .insert(name, None);
                }
            }
        }
        self.fn_frames.push(FnFrame {
            bound,
            arguments: super::ArgumentsKind::Plain {
                origins: Vec::new(),
                unverified: false,
            },
            event_param: None,
            is_form_handler: false,
            this_is_component: is_component,
        });
        if is_component {
            let first = constructor.params.iter().find_map(|param| match param {
                swc_core::ecma::ast::ParamOrTsParamProp::Param(param) => Some(&param.pat),
                swc_core::ecma::ast::ParamOrTsParamProp::TsParamProp(_) => None,
            });
            self.seed_component_param(first);
        }
        constructor.visit_children_with(self);
        self.fn_frames.pop();
        self.scopes.pop();
    }

    fn visit_catch_clause(&mut self, clause: &swc_core::ecma::ast::CatchClause) {
        self.scopes.push(BTreeMap::new());
        if let Some(param) = &clause.param {
            for name in pat_bound_names(param) {
                self.scopes
                    .last_mut()
                    .expect("scope exists")
                    .insert(name, None);
            }
        }
        clause.body.visit_with(self);
        self.scopes.pop();
    }

    fn visit_arrow_expr(&mut self, a: &ArrowExpr) {
        if self.module_calls_only {
            return;
        }
        let is_handler = self.handler_spans.contains(&span_tuple(a.span()));
        self.scopes.push(BTreeMap::new());
        for param in &a.params {
            for name in pat_bound_names(param) {
                self.scopes
                    .last_mut()
                    .expect("scope exists")
                    .insert(name, None);
            }
        }
        let is_form_handler = self.form_handler_spans.contains(&span_tuple(a.span()));
        // An arrow captures the enclosing `this`: inside a component
        // method it still sees the component instance (PR3 #74).
        let captures_component_this = self
            .fn_frames
            .last()
            .is_some_and(|frame| frame.this_is_component);
        self.fn_frames.push(FnFrame {
            bound: a.params.iter().flat_map(pat_bound_names).collect(),
            arguments: super::ArgumentsKind::Inherited,
            event_param: is_form_handler
                .then(|| form_event_param(a.params.first()))
                .flatten(),
            is_form_handler,
            this_is_component: captures_component_this
                || self
                    .component_class_method_spans
                    .contains(&span_tuple(a.span())),
        });
        self.seed_unverified_arrow(a);
        if self.component_spans.contains(&span_tuple(a.span())) {
            self.seed_component_param(a.params.first());
        }
        let first_param = a.params.first().and_then(pat_ident_name);
        let guarded = is_handler
            && match &*a.body {
                swc_core::ecma::ast::ArrowFunctionBody::FunctionBody(block) => {
                    Self::origin_guarded(&block.stmts, first_param.as_deref())
                }
                swc_core::ecma::ast::ArrowFunctionBody::Expr(_) => false,
            };
        self.seed_handler_param(first_param, is_handler && !guarded, span_tuple(a.span()));
        self.seed_params_for(span_tuple(a.span()), &a.params);
        if let Some(first) = a.params.first() {
            self.seed_handler_pattern(first, is_handler);
        }
        a.visit_children_with(self);
        self.fn_frames.pop();
        self.scopes.pop();
    }
}
