//! Resolve a narrow subset of file-local aliases without evaluating JavaScript.

use super::{concatenated_route, string_literal_value};
use std::collections::HashMap;
use swc_core::common::{BytePos, Span};
use swc_core::ecma::ast::{
    ArrowExpr, ArrowFunctionBody, CallExpr, Callee, Decl, Expr, FnDecl, Function, FunctionBody,
    Ident, MemberExpr, MemberProp, Module, Pat, Stmt, WithStmt,
};
use swc_core::ecma::visit::{Visit, VisitWith};

struct Binding {
    route: String,
    function_body: Span,
    initializer_end: BytePos,
}

#[derive(Default)]
struct Bindings(HashMap<String, Binding>);

impl Bindings {
    fn collect_body(&mut self, body: &FunctionBody) {
        for stmt in &body.stmts {
            let Stmt::Decl(Decl::Var(var)) = stmt else {
                continue;
            };
            for decl in &var.decls {
                if let Pat::Ident(name) = &decl.name {
                    if let Some(route) = decl.init.as_deref().and_then(concatenated_route) {
                        self.0.insert(
                            name.id.sym.to_string(),
                            Binding {
                                route,
                                function_body: body.span,
                                initializer_end: var.span.hi,
                            },
                        );
                    }
                }
            }
        }
    }
}

impl Visit for Bindings {
    fn visit_function(&mut self, function: &Function) {
        if let Some(body) = &function.body {
            self.collect_body(body);
        }
        function.visit_children_with(self);
    }

    fn visit_arrow_expr(&mut self, arrow: &ArrowExpr) {
        if let ArrowFunctionBody::FunctionBody(body) = arrow.body.as_ref() {
            self.collect_body(body);
        }
        arrow.visit_children_with(self);
    }
}

#[derive(Default)]
struct Uses {
    occurrences: usize,
    reads: Vec<Read>,
}

struct Read {
    span: Span,
    enclosing_declaration: Option<BytePos>,
}

struct References<'a> {
    names: HashMap<&'a str, Uses>,
    fetch_names: usize,
    fetch_calls: usize,
    dynamic_scope: bool,
    enclosing_declaration: Option<BytePos>,
}

impl Visit for References<'_> {
    fn visit_ident(&mut self, ident: &Ident) {
        match ident.sym.as_ref() {
            "eval" => self.dynamic_scope = true,
            "fetch" => self.fetch_names += 1,
            name => {
                if let Some(uses) = self.names.get_mut(name) {
                    uses.occurrences += 1;
                }
            }
        }
    }

    fn visit_call_expr(&mut self, call: &CallExpr) {
        if is_fetch(call) {
            self.fetch_calls += 1;
        }
        if let Some(arg) = fetch_alias(call) {
            if let Some(uses) = self.names.get_mut(arg.sym.as_ref()) {
                uses.reads.push(Read {
                    span: arg.span,
                    enclosing_declaration: self.enclosing_declaration,
                });
            }
        }
        call.visit_children_with(self);
    }

    fn visit_fn_decl(&mut self, decl: &FnDecl) {
        let parent = self.enclosing_declaration.replace(decl.function.span.lo);
        decl.visit_children_with(self);
        self.enclosing_declaration = parent;
    }

    fn visit_member_expr(&mut self, member: &MemberExpr) {
        // Explicit references to the global property could replace fetch.
        if matches!(member.obj.as_ref(), Expr::Ident(id) if matches!(id.sym.as_ref(), "globalThis" | "self" | "window"))
        {
            let is_fetch = match &member.prop {
                MemberProp::Ident(name) => name.sym == "fetch",
                MemberProp::Computed(prop) => {
                    string_literal_value(&prop.expr).as_deref() == Some("fetch")
                }
                MemberProp::PrivateName(_) => false,
            };
            self.dynamic_scope |= is_fetch;
        }
        member.visit_children_with(self);
    }

    fn visit_with_stmt(&mut self, stmt: &WithStmt) {
        self.dynamic_scope = true;
        stmt.visit_children_with(self);
    }
}

fn is_fetch(call: &CallExpr) -> bool {
    matches!(&call.callee, Callee::Expr(expr) if matches!(expr.as_ref(), Expr::Ident(id) if id.sym == "fetch"))
}

fn fetch_alias(call: &CallExpr) -> Option<&Ident> {
    if !is_fetch(call) {
        return None;
    }
    let arg = call.args.first()?;
    if arg.spread.is_none() {
        if let Expr::Ident(ident) = arg.expr.as_ref() {
            return Some(ident);
        }
    }
    None
}

/// Templates indexed by the exact read that the analysis can resolve.
#[derive(Default)]
pub(super) struct LocalRoutes(HashMap<Span, String>);

impl LocalRoutes {
    pub(super) fn collect(module: &Module) -> Self {
        let mut bindings = Bindings::default();
        module.visit_with(&mut bindings);
        if bindings.0.is_empty() {
            return Self::default();
        }
        let mut references = References {
            names: bindings
                .0
                .keys()
                .map(|name| (name.as_str(), Uses::default()))
                .collect(),
            fetch_names: 0,
            fetch_calls: 0,
            dynamic_scope: false,
            enclosing_declaration: None,
        };
        module.visit_with(&mut references);
        if references.dynamic_scope || references.fetch_names != references.fetch_calls {
            return Self::default();
        }
        let mut routes = HashMap::new();
        for (name, uses) in references.names {
            // Apart from its declaration, accept only reads as fetch arguments.
            // Shadowing, writes and all other reference forms fail closed.
            if uses.occurrences != uses.reads.len() + 1 {
                continue;
            }
            let binding = &bindings.0[name];
            for read in uses.reads {
                // A nested declaration can be invoked before the initializer,
                // even if its body is textually later.
                let hoisted = read
                    .enclosing_declaration
                    .is_some_and(|start| start >= binding.initializer_end);
                if binding.function_body.contains(read.span)
                    && read.span.lo >= binding.initializer_end
                    && !hoisted
                {
                    routes.insert(read.span, binding.route.clone());
                }
            }
        }
        Self(routes)
    }

    pub(super) fn get(&self, call: &CallExpr) -> Option<&str> {
        self.0.get(&fetch_alias(call)?.span).map(String::as_str)
    }
}
