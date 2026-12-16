//! Closure-capture flows inside a summarized body (PR3 #75).
//!
//! The summary visitor runs with `module_calls_only`, so nested
//! function bodies are not visited and a parameter captured by an
//! invoked closure was invisible:
//! `function show(x) { items.forEach(() => { el.innerHTML = x; }); }`
//! summarized clean even when called with a tainted argument. This
//! pass finds nested function/arrow literals that the body actually
//! invokes — callback arguments, `on*` handler assignments, IIFEs,
//! and inner bindings called or passed by name — and analyzes each
//! with the outer scope (parameter markers and captured locals) in
//! place, so a captured marker reaching a sink becomes a
//! parameter-to-sink entry of the outer summary.
//!
//! Boundaries: a nested function that is only defined, returned or
//! stored is not analyzed (its caller is elsewhere; returned
//! closures stay unmodeled), an inner binding that is reassigned is
//! skipped, nesting is capped, and the callback's own parameters
//! are clean except the iteration/`then`/`catch` first parameter
//! (seeded from the receiver) and IIFE parameters (seeded from the
//! arguments). A callback passed to an unknown function is assumed
//! invoked — the same may-flow stance as unknown-call propagation.

use super::super::super::super::ast::{
    member_expr_path, member_path, member_prop_name, pat_bound_names,
};
use super::super::{Body, CallableRegistry, Raw};
use super::apply_statement;
use crate::extractors::metadata::domsinks::taint::{SinkContext, TaintVisitor};
use std::collections::{BTreeMap, BTreeSet};
use swc_core::ecma::ast::{
    ArrowExpr, AssignExpr, AssignTarget, CallExpr, Callee, Expr, Function, Pat, SimpleAssignTarget,
    Stmt, VarDeclarator,
};
use swc_core::ecma::visit::{Visit, VisitWith};

const MAX_INVOKED_CLOSURES: usize = 16;
const MAX_CAPTURE_DEPTH: usize = 2;

/// Owned closure shape: the `Visit` trait does not carry the AST
/// lifetime, so collected closures are cloned (bounded by the
/// invoked-closure cap and the summary body-size cap).
enum CaptureBody {
    Block(Vec<Stmt>),
    Expr(Box<Expr>),
}

struct Nested {
    params: Vec<Pat>,
    /// Arrows inherit the outer `arguments`; plain functions get
    /// their own, seeded from their parameters.
    is_arrow: bool,
    body: CaptureBody,
    /// Parameter index -> expression whose taint seeds it
    /// (iteration/`then` receiver, IIFE argument).
    seeds: Vec<(usize, Expr)>,
}

/// Cheap pre-check before cloning a closure body: a capture trace
/// needs a sink-shaped node (or a call to a helper with a known
/// param-to-sink summary) somewhere inside, nested closures
/// included. Most callbacks in large bundles have neither.
fn body_may_sink(stmts: &[Stmt], sink_helpers: &BTreeSet<String>) -> bool {
    struct Scan<'a> {
        sink_helpers: &'a BTreeSet<String>,
        found: bool,
    }
    impl Visit for Scan<'_> {
        fn visit_member_expr(&mut self, member: &swc_core::ecma::ast::MemberExpr) {
            if let Some(prop) = member_prop_name(member) {
                let lower = prop.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "innerhtml"
                        | "outerhtml"
                        | "srcdoc"
                        | "href"
                        | "formaction"
                        | "action"
                        | "src"
                        | "__html"
                ) || lower.starts_with("on")
                {
                    self.found = true;
                }
            }
            member.visit_children_with(self);
        }
        fn visit_call_expr(&mut self, call: &CallExpr) {
            if let Callee::Expr(callee) = &call.callee {
                match &**callee {
                    Expr::Ident(id)
                        if matches!(
                            id.sym.as_ref(),
                            "eval" | "setTimeout" | "setInterval" | "$" | "jQuery"
                        ) || self.sink_helpers.contains(id.sym.as_ref()) =>
                    {
                        self.found = true;
                    }
                    Expr::Member(member)
                        if matches!(
                            member_prop_name(member).as_deref(),
                            Some(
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
                                    | "setAttribute"
                                    | "open"
                                    | "assign"
                                    | "replace"
                                    | "createContextualFragment"
                            )
                        ) || member_expr_path(member)
                            .is_some_and(|path| self.sink_helpers.contains(&path)) =>
                    {
                        self.found = true;
                    }
                    _ => {}
                }
            }
            call.visit_children_with(self);
        }
    }
    let mut scan = Scan {
        sink_helpers,
        found: false,
    };
    for stmt in stmts {
        stmt.visit_with(&mut scan);
        if scan.found {
            return true;
        }
    }
    false
}

fn nested_of(
    expr: &Expr,
    seeds: Vec<(usize, Expr)>,
    sink_helpers: &BTreeSet<String>,
) -> Option<Nested> {
    match expr {
        Expr::Paren(paren) => nested_of(&paren.expr, seeds, sink_helpers),
        Expr::Fn(fn_expr)
            if !fn_expr.function.is_generator
                && fn_expr
                    .function
                    .body
                    .as_ref()
                    .is_some_and(|body| body_may_sink(&body.stmts, sink_helpers)) =>
        {
            Some(Nested {
                params: fn_expr
                    .function
                    .params
                    .iter()
                    .map(|p| p.pat.clone())
                    .collect(),
                body: CaptureBody::Block(
                    fn_expr
                        .function
                        .body
                        .as_ref()
                        .map_or_else(Vec::new, |body| body.stmts.clone()),
                ),
                seeds,
                is_arrow: false,
            })
        }
        Expr::Arrow(arrow)
            if match &*arrow.body {
                swc_core::ecma::ast::ArrowFunctionBody::FunctionBody(block) => {
                    body_may_sink(&block.stmts, sink_helpers)
                }
                swc_core::ecma::ast::ArrowFunctionBody::Expr(expr) => body_may_sink(
                    &[Stmt::Expr(swc_core::ecma::ast::ExprStmt {
                        span: swc_core::common::DUMMY_SP,
                        expr: expr.clone(),
                    })],
                    sink_helpers,
                ),
            } =>
        {
            Some(Nested {
                is_arrow: true,
                params: arrow.params.clone(),
                body: match &*arrow.body {
                    swc_core::ecma::ast::ArrowFunctionBody::FunctionBody(block) => {
                        CaptureBody::Block(block.stmts.clone())
                    }
                    swc_core::ecma::ast::ArrowFunctionBody::Expr(expr) => {
                        CaptureBody::Expr(expr.clone())
                    }
                },
                seeds,
            })
        }
        _ => None,
    }
}

#[derive(Default)]
struct Scan {
    sink_helpers: BTreeSet<String>,
    invoked: Vec<Nested>,
    defs: BTreeMap<String, Nested>,
    called: BTreeSet<String>,
    reassigned: BTreeSet<String>,
}

impl Scan {
    fn define(&mut self, name: String, nested: Nested) {
        // A second definition of the same name is ambiguous.
        if self.defs.insert(name.clone(), nested).is_some() {
            self.reassigned.insert(name);
        }
    }
}

impl Visit for Scan {
    // Nested bodies are collected, never descended into here; the
    // recursive pass handles closures inside closures.
    fn visit_function(&mut self, _: &Function) {}
    fn visit_arrow_expr(&mut self, _: &ArrowExpr) {}
    fn visit_class(&mut self, _: &swc_core::ecma::ast::Class) {}

    fn visit_fn_decl(&mut self, decl: &swc_core::ecma::ast::FnDecl) {
        if !decl.function.is_generator
            && decl
                .function
                .body
                .as_ref()
                .is_some_and(|body| body_may_sink(&body.stmts, &self.sink_helpers))
        {
            self.define(
                decl.ident.sym.to_string(),
                Nested {
                    params: decl.function.params.iter().map(|p| p.pat.clone()).collect(),
                    body: CaptureBody::Block(
                        decl.function
                            .body
                            .as_ref()
                            .map_or_else(Vec::new, |body| body.stmts.clone()),
                    ),
                    seeds: Vec::new(),
                    is_arrow: false,
                },
            );
        }
    }

    fn visit_var_declarator(&mut self, decl: &VarDeclarator) {
        if let (Pat::Ident(bi), Some(init)) = (&decl.name, &decl.init) {
            if let Some(nested) = nested_of(init, Vec::new(), &self.sink_helpers) {
                self.define(bi.id.sym.to_string(), nested);
                return;
            }
        }
        decl.visit_children_with(self);
    }

    fn visit_assign_expr(&mut self, assign: &AssignExpr) {
        let target = match &assign.left {
            AssignTarget::Simple(SimpleAssignTarget::Ident(bi)) => Some(bi.id.sym.to_string()),
            AssignTarget::Simple(SimpleAssignTarget::Member(member)) => member_expr_path(member),
            _ => None,
        };
        if assign.op == swc_core::ecma::ast::AssignOp::Assign {
            if let Some(nested) = nested_of(&assign.right, Vec::new(), &self.sink_helpers) {
                match &target {
                    // `el.onclick = () => sink(x)`: invoked by the event.
                    Some(path)
                        if path
                            .rsplit('.')
                            .next()
                            .is_some_and(|prop| prop.starts_with("on")) =>
                    {
                        self.invoked.push(nested);
                    }
                    Some(name) => {
                        self.define(name.clone(), nested);
                        // An assignment definition is also a
                        // reassignment risk unless it is the only
                        // one; `define` flags duplicates, and any
                        // later plain assignment lands below.
                        return;
                    }
                    None => {}
                }
                return;
            }
        }
        if let Some(name) = target {
            self.reassigned.insert(name);
        }
        assign.right.visit_with(self);
    }

    fn visit_update_expr(&mut self, update: &swc_core::ecma::ast::UpdateExpr) {
        if let Some(path) = member_path(&update.arg) {
            self.reassigned.insert(path);
        }
    }

    fn visit_call_expr(&mut self, call: &CallExpr) {
        let Callee::Expr(callee) = &call.callee else {
            call.visit_children_with(self);
            return;
        };
        // IIFE: parameters seed from the arguments.
        if let Some(nested) = nested_of(
            callee,
            call.args
                .iter()
                .enumerate()
                .filter(|(_, arg)| arg.spread.is_none())
                .map(|(index, arg)| (index, (*arg.expr).clone()))
                .collect(),
            &self.sink_helpers,
        ) {
            self.invoked.push(nested);
        } else if let Some(path) = member_path(callee) {
            self.called.insert(path);
        }
        // Callback arguments are invoked by the callee. The
        // iteration/promise first parameter carries the receiver.
        let receiver_seed = match &**callee {
            Expr::Member(member)
                if matches!(
                    member_prop_name(member).as_deref(),
                    Some(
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
                    )
                ) =>
            {
                Some(&*member.obj)
            }
            _ => None,
        };
        for (index, arg) in call.args.iter().enumerate() {
            if arg.spread.is_none() {
                let seeds = if index == 0 {
                    receiver_seed
                        .map(|expr| vec![(0, expr.clone())])
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                if let Some(nested) = nested_of(&arg.expr, seeds, &self.sink_helpers) {
                    self.invoked.push(nested);
                    continue;
                }
                if let Some(path) = member_path(&arg.expr) {
                    // Passed by name: `addEventListener('click', show)`,
                    // `items.forEach(show)`.
                    self.called.insert(path);
                    continue;
                }
            }
            arg.expr.visit_with(self);
        }
        if nested_of(callee, Vec::new(), &self.sink_helpers).is_none() {
            callee.visit_with(self);
        }
    }
}

/// Analyze the invoked closures of one body with the outer visitor's
/// scope captured, appending their traces to `traces`.
fn nested_frame(
    nested: &Nested,
    visitor: &TaintVisitor,
) -> crate::extractors::metadata::domsinks::taint::FnFrame {
    use crate::extractors::metadata::domsinks::taint::{ArgumentsKind, FnFrame};
    let shadowed = nested.params.iter().any(|param| {
        pat_bound_names(param)
            .iter()
            .any(|name| name == "arguments")
    });
    FnFrame {
        bound: nested.params.iter().flat_map(pat_bound_names).collect(),
        arguments: if nested.is_arrow || shadowed {
            ArgumentsKind::Inherited
        } else {
            ArgumentsKind::Plain {
                origins: nested
                    .params
                    .iter()
                    .map(|param| {
                        pat_bound_names(param)
                            .iter()
                            .find_map(|name| visitor.lookup(name))
                            .map(|taint| taint.origin)
                    })
                    .collect(),
                unverified: false,
            }
        },
        event_param: None,
        is_form_handler: false,
        this_is_component: false,
    }
}

fn capture_traces(
    body: &CaptureBody,
    outer: &TaintVisitor,
    helpers: &CallableRegistry,
    depth: usize,
    traces: &mut Vec<(String, SinkContext)>,
) {
    if depth > MAX_CAPTURE_DEPTH {
        return;
    }
    let mut scan = Scan {
        sink_helpers: helpers
            .functions
            .iter()
            .filter(|(_, function)| !function.sinks.is_empty())
            .flat_map(|(key, _)| {
                [
                    key.clone(),
                    key.rsplit('.').next().unwrap_or(key).to_owned(),
                ]
            })
            .chain(
                helpers
                    .methods
                    .iter()
                    .filter(|(_, function)| !function.sinks.is_empty())
                    .map(|(prop, _)| prop.clone()),
            )
            .collect(),
        ..Scan::default()
    };
    match body {
        CaptureBody::Block(stmts) => {
            for stmt in stmts {
                stmt.visit_with(&mut scan);
            }
        }
        CaptureBody::Expr(expr) => expr.visit_with(&mut scan),
    }
    let mut invoked = scan.invoked;
    for (name, nested) in scan.defs {
        if scan.called.contains(&name) && !scan.reassigned.contains(&name) {
            invoked.push(nested);
        }
    }
    for nested in invoked.into_iter().take(MAX_INVOKED_CLOSURES) {
        if let CaptureBody::Block(stmts) = &nested.body {
            if stmts.len() > 64 {
                continue;
            }
        }
        let mut visitor = TaintVisitor::new();
        visitor.module_calls_only = true;
        helpers.seed(&mut visitor);
        // Captured inner scopes (parameter markers, locals,
        // intermediate closure scopes), then the closure's own
        // parameters shadowing them. The module scope is not
        // captured: module variables are not seeded into summaries,
        // and its callable keys would read as shadowing bindings.
        for scope in outer.scopes.iter().skip(1) {
            visitor.scopes.push(scope.clone());
        }
        visitor.scopes.push(BTreeMap::new());
        for param in &nested.params {
            for name in pat_bound_names(param) {
                visitor
                    .scopes
                    .last_mut()
                    .expect("scope exists")
                    .insert(name, None);
            }
        }
        for (index, seed_expr) in &nested.seeds {
            if let (Some(param), Some(taint)) =
                (nested.params.get(*index), outer.classify(seed_expr))
            {
                for name in pat_bound_names(param) {
                    visitor.insert_taint(name, taint.clone());
                }
            }
        }
        visitor.fn_frames.clone_from(&outer.fn_frames);
        visitor.fn_frames.push(nested_frame(&nested, &visitor));
        let mut returned = None;
        let mut returned_element = None;
        let applied = match &nested.body {
            CaptureBody::Block(stmts) => stmts.iter().all(|stmt| {
                apply_statement(&mut visitor, stmt, &mut returned, &mut returned_element).is_some()
            }),
            CaptureBody::Expr(expr) => {
                expr.visit_with(&mut visitor);
                true
            }
        };
        if !applied {
            continue;
        }
        for ((trace, _), context) in visitor
            .traces
            .iter()
            .cloned()
            .zip(visitor.trace_contexts.iter().copied())
        {
            traces.push((trace, context));
        }
        // Closures inside this closure capture its scope too.
        capture_traces(&nested.body, &visitor, helpers, depth + 1, traces);
    }
}

/// Append closure-capture traces of a summarized callable to its
/// visitor, before parameter-to-sink extraction (PR3 #75).
pub(super) fn append_capture_traces(
    raw: &Raw,
    helpers: &CallableRegistry,
    visitor: &mut TaintVisitor,
) {
    let body = match &raw.body {
        Body::Block(stmts) => CaptureBody::Block(stmts.to_vec()),
        Body::Expr(expr) => CaptureBody::Expr(Box::new((*expr).clone())),
    };
    let mut traces = Vec::new();
    capture_traces(&body, visitor, helpers, 0, &mut traces);
    for (trace, context) in traces {
        if !visitor
            .traces
            .iter()
            .any(|(existing, _)| existing == &trace)
        {
            visitor
                .traces
                .push((trace, webrev_core::Confidence::Medium));
            visitor.trace_contexts.push(context);
            visitor.trace_scores.push(0);
        }
    }
}
