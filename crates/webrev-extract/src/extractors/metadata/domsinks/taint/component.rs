//! JSX-gated component detection and `component.prop` seeding
//! (PR3 #74).
//!
//! A function looks like a React component when its name is
//! capitalized (`function Card(props)`, `const Card = (props) => …`),
//! when it returns JSX (or a `createElement`/`jsx` runtime call), or
//! when it is wrapped in `memo`/`forwardRef`. A class looks like a
//! component when it extends `Component`/`PureComponent` or its
//! `render` returns JSX. Only then are `props.*`, destructured props
//! and `this.props.*` seeded, at the conditional tier: the caller may
//! or may not feed the prop from a real source, so the flow is a
//! candidate (`component.prop`, Medium), never a verified flow. A
//! plain utility's `props` parameter is deliberately not seeded.

use super::super::ast::{member_path, member_prop_name, pat_bound_names, span_tuple};
use super::{TaintVisitor, COMPONENT_PROP_ORIGIN};
use std::collections::BTreeSet;
use swc_core::common::Spanned;
use swc_core::ecma::ast::{
    ArrowExpr, ArrowFunctionBody, AssignTarget, Callee, Class, ClassMember, DefaultDecl, Expr,
    Function, Pat, SimpleAssignTarget, Stmt,
};
use swc_core::ecma::visit::{Visit, VisitWith};

/// PascalCase-ish name: React components are capitalized, plain
/// utilities and handlers conventionally are not.
fn is_capitalized(name: &str) -> bool {
    name.chars().next().is_some_and(char::is_uppercase)
}

/// Search for JSX / `createElement` in an expression without
/// descending into nested functions, arrows or classes (their
/// returns are not this function's return).
#[derive(Default)]
struct JsxSearch {
    found: bool,
}

impl Visit for JsxSearch {
    fn visit_jsx_element(&mut self, _: &swc_core::ecma::ast::JSXElement) {
        self.found = true;
    }
    fn visit_jsx_fragment(&mut self, _: &swc_core::ecma::ast::JSXFragment) {
        self.found = true;
    }
    fn visit_call_expr(&mut self, call: &swc_core::ecma::ast::CallExpr) {
        if let Callee::Expr(callee) = &call.callee {
            let is_react_factory = match &**callee {
                Expr::Ident(id) => {
                    matches!(id.sym.as_ref(), "createElement" | "jsx" | "jsxs")
                }
                // `React.createElement` only: `document.createElement`
                // is a DOM call, not a component return.
                Expr::Member(m) => {
                    member_prop_name(m).as_deref() == Some("createElement")
                        && member_path(&m.obj).as_deref() == Some("React")
                }
                _ => false,
            };
            if is_react_factory {
                self.found = true;
            }
        }
        call.visit_children_with(self);
    }
    fn visit_function(&mut self, _: &Function) {}
    fn visit_arrow_expr(&mut self, _: &ArrowExpr) {}
    fn visit_class(&mut self, _: &Class) {}
}

fn expr_is_jsx(expr: &Expr) -> bool {
    let mut search = JsxSearch::default();
    expr.visit_with(&mut search);
    search.found
}

/// Does this function body return JSX (directly, through a
/// ternary/logical/array arm, or via a variable bound to JSX)?
struct ReturnSearch<'a> {
    jsx_vars: &'a BTreeSet<String>,
    found: bool,
}
impl Visit for ReturnSearch<'_> {
    fn visit_return_stmt(&mut self, stmt: &swc_core::ecma::ast::ReturnStmt) {
        if let Some(arg) = &stmt.arg {
            if expr_is_jsx(arg)
                || matches!(&**arg, Expr::Ident(id) if self.jsx_vars.contains(id.sym.as_ref()))
            {
                self.found = true;
            }
        }
    }
    fn visit_function(&mut self, _: &Function) {}
    fn visit_arrow_expr(&mut self, _: &ArrowExpr) {}
    fn visit_class(&mut self, _: &Class) {}
}

fn body_returns_jsx(stmts: &[Stmt]) -> bool {
    // Variables bound to a JSX value in this body (`const view =
    // <div/>; return view;`).
    let mut jsx_vars: BTreeSet<String> = BTreeSet::new();
    for stmt in stmts {
        if let Stmt::Decl(swc_core::ecma::ast::Decl::Var(var)) = stmt {
            for decl in &var.decls {
                if let (Pat::Ident(bi), Some(init)) = (&decl.name, &decl.init) {
                    if expr_is_jsx(init) {
                        jsx_vars.insert(bi.id.sym.to_string());
                    }
                }
            }
        }
    }
    let mut search = ReturnSearch {
        jsx_vars: &jsx_vars,
        found: false,
    };
    for stmt in stmts {
        stmt.visit_with(&mut search);
    }
    search.found
}

fn function_returns_jsx(function: &Function) -> bool {
    function
        .body
        .as_ref()
        .is_some_and(|body| body_returns_jsx(&body.stmts))
}

fn arrow_returns_jsx(arrow: &ArrowExpr) -> bool {
    match &*arrow.body {
        ArrowFunctionBody::Expr(expr) => expr_is_jsx(expr),
        ArrowFunctionBody::FunctionBody(block) => body_returns_jsx(&block.stmts),
    }
}

/// Unwrap parentheses and TypeScript-only wrappers.
fn unwrap_expr(expr: &Expr) -> &Expr {
    match expr {
        Expr::Paren(p) => unwrap_expr(&p.expr),
        Expr::TsAs(ts) => unwrap_expr(&ts.expr),
        Expr::TsSatisfies(ts) => unwrap_expr(&ts.expr),
        Expr::TsNonNull(ts) => unwrap_expr(&ts.expr),
        Expr::TsTypeAssertion(ts) => unwrap_expr(&ts.expr),
        _ => expr,
    }
}

/// Pre-scan collecting component function spans and component-class
/// method spans for one module.
#[derive(Default)]
struct ComponentScan {
    component_spans: BTreeSet<(usize, usize)>,
    class_method_spans: BTreeSet<(usize, usize)>,
}

impl ComponentScan {
    fn check_function(&mut self, name: Option<&str>, function: &Function) {
        if name.is_some_and(is_capitalized) || function_returns_jsx(function) {
            self.component_spans.insert(span_tuple(function.span()));
        }
    }

    fn check_arrow(&mut self, name: Option<&str>, arrow: &ArrowExpr) {
        if name.is_some_and(is_capitalized) || arrow_returns_jsx(arrow) {
            self.component_spans.insert(span_tuple(arrow.span()));
        }
    }

    /// An expression bound to `name` (variable, assignment, export,
    /// object property): a function/arrow, a `memo`/`forwardRef`
    /// wrapper around one, or a class.
    fn check_named_expr(&mut self, name: Option<&str>, expr: &Expr) {
        match unwrap_expr(expr) {
            Expr::Arrow(arrow) => self.check_arrow(name, arrow),
            Expr::Fn(fn_expr) => {
                let inner = fn_expr.ident.as_ref().map(|id| id.sym.as_ref());
                self.check_function(
                    if inner.is_some_and(is_capitalized) {
                        inner
                    } else {
                        name
                    },
                    &fn_expr.function,
                );
            }
            Expr::Class(class_expr) => {
                let inner = class_expr.ident.as_ref().map(|id| id.sym.as_ref());
                self.check_class(
                    if inner.is_some_and(is_capitalized) {
                        inner
                    } else {
                        name
                    },
                    &class_expr.class,
                );
            }
            Expr::Call(call) => {
                // `memo((props) => …)`, `React.forwardRef((props, ref) => …)`:
                // the wrapper itself is a component signal, whatever
                // the binding is called.
                let wrapper = match &call.callee {
                    Callee::Expr(callee) => match &**callee {
                        Expr::Ident(id) => Some(id.sym.as_ref().to_owned()),
                        // `React.memo`/`React.forwardRef` only: a
                        // local `utils.memo` is a memoizer, not React.
                        Expr::Member(m) if member_path(&m.obj).as_deref() == Some("React") => {
                            member_prop_name(m)
                        }
                        _ => None,
                    },
                    _ => None,
                };
                if matches!(wrapper.as_deref(), Some("memo" | "forwardRef")) {
                    if let Some(arg) = call.args.first().filter(|arg| arg.spread.is_none()) {
                        match unwrap_expr(&arg.expr) {
                            Expr::Arrow(arrow) => {
                                self.component_spans.insert(span_tuple(arrow.span()));
                            }
                            Expr::Fn(fn_expr) => {
                                self.component_spans
                                    .insert(span_tuple(fn_expr.function.span()));
                            }
                            _ => {}
                        }
                    }
                }
            }
            // `const Card = cond ? (props) => … : (props) => …`:
            // the binding name gates both arms.
            Expr::Cond(cond) => {
                self.check_named_expr(name, &cond.cons);
                self.check_named_expr(name, &cond.alt);
            }
            Expr::Bin(bin)
                if matches!(
                    bin.op,
                    swc_core::ecma::ast::BinaryOp::LogicalOr
                        | swc_core::ecma::ast::BinaryOp::LogicalAnd
                        | swc_core::ecma::ast::BinaryOp::NullishCoalescing
                ) =>
            {
                self.check_named_expr(name, &bin.left);
                self.check_named_expr(name, &bin.right);
            }
            _ => {}
        }
    }

    fn check_class(&mut self, _name: Option<&str>, class: &Class) {
        let extends_component = class.super_class.as_ref().is_some_and(|super_class| {
            member_path(super_class).is_some_and(|path| {
                matches!(path.rsplit('.').next(), Some("Component" | "PureComponent"))
            })
        });
        let render_returns_jsx = class.body.iter().any(|member| match member {
            ClassMember::Method(method) => {
                let is_render = match &method.key {
                    swc_core::ecma::ast::PropName::Ident(id) => id.sym.as_ref() == "render",
                    swc_core::ecma::ast::PropName::Str(s) => s.value.to_string_lossy() == "render",
                    _ => false,
                };
                is_render && function_returns_jsx(&method.function)
            }
            _ => false,
        });
        if !extends_component && !render_returns_jsx {
            return;
        }
        for member in &class.body {
            match member {
                // Instance methods/constructor: `this` is the
                // component. Statics see the class, not an instance,
                // so their `this.props` must not seed.
                ClassMember::Method(method) if !method.is_static => {
                    self.class_method_spans
                        .insert(span_tuple(method.function.span()));
                }
                ClassMember::Constructor(constructor) => {
                    self.class_method_spans
                        .insert(span_tuple(constructor.span()));
                }
                ClassMember::ClassProp(prop) if !prop.is_static => {
                    if let Some(value) = &prop.value {
                        match unwrap_expr(value) {
                            Expr::Arrow(arrow) => {
                                self.class_method_spans.insert(span_tuple(arrow.span()));
                            }
                            Expr::Fn(fn_expr) => {
                                self.class_method_spans
                                    .insert(span_tuple(fn_expr.function.span()));
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

impl Visit for ComponentScan {
    fn visit_fn_decl(&mut self, decl: &swc_core::ecma::ast::FnDecl) {
        self.check_function(Some(decl.ident.sym.as_ref()), &decl.function);
        decl.visit_children_with(self);
    }

    fn visit_class_decl(&mut self, decl: &swc_core::ecma::ast::ClassDecl) {
        self.check_class(Some(decl.ident.sym.as_ref()), &decl.class);
        decl.visit_children_with(self);
    }

    fn visit_var_declarator(&mut self, decl: &swc_core::ecma::ast::VarDeclarator) {
        if let (Pat::Ident(bi), Some(init)) = (&decl.name, &decl.init) {
            self.check_named_expr(Some(bi.id.sym.as_ref()), init);
        }
        decl.visit_children_with(self);
    }

    fn visit_assign_expr(&mut self, assign: &swc_core::ecma::ast::AssignExpr) {
        let name = match &assign.left {
            AssignTarget::Simple(SimpleAssignTarget::Ident(bi)) => {
                Some(bi.id.sym.as_ref().to_owned())
            }
            AssignTarget::Simple(SimpleAssignTarget::Member(m)) => member_prop_name(m),
            _ => None,
        };
        self.check_named_expr(name.as_deref(), &assign.right);
        assign.visit_children_with(self);
    }

    fn visit_export_default_expr(&mut self, export: &swc_core::ecma::ast::ExportDefaultExpr) {
        self.check_named_expr(None, &export.expr);
        export.visit_children_with(self);
    }

    fn visit_export_default_decl(&mut self, export: &swc_core::ecma::ast::ExportDefaultDecl) {
        match &export.decl {
            DefaultDecl::Fn(fn_expr) => {
                let name = fn_expr.ident.as_ref().map(|id| id.sym.as_ref());
                self.check_function(name, &fn_expr.function);
            }
            DefaultDecl::Class(class_expr) => {
                let name = class_expr.ident.as_ref().map(|id| id.sym.as_ref());
                self.check_class(name, &class_expr.class);
            }
            DefaultDecl::TsInterfaceDecl(_) => {}
        }
        export.visit_children_with(self);
    }

    fn visit_key_value_prop(&mut self, prop: &swc_core::ecma::ast::KeyValueProp) {
        let name = match &prop.key {
            swc_core::ecma::ast::PropName::Ident(id) => Some(id.sym.as_ref().to_owned()),
            swc_core::ecma::ast::PropName::Str(s) => Some(s.value.to_string_lossy().into_owned()),
            _ => None,
        };
        self.check_named_expr(name.as_deref(), &prop.value);
        prop.visit_children_with(self);
    }

    fn visit_return_stmt(&mut self, stmt: &swc_core::ecma::ast::ReturnStmt) {
        // HOC shape: `return (props) => { …; return <div/>; }` —
        // the returned arrow is a component by its JSX/wrapper.
        if let Some(arg) = &stmt.arg {
            self.check_named_expr(None, arg);
        }
        stmt.visit_children_with(self);
    }

    fn visit_method_prop(&mut self, prop: &swc_core::ecma::ast::MethodProp) {
        let name = match &prop.key {
            swc_core::ecma::ast::PropName::Ident(id) => Some(id.sym.as_ref().to_owned()),
            swc_core::ecma::ast::PropName::Str(s) => Some(s.value.to_string_lossy().into_owned()),
            _ => None,
        };
        self.check_function(name.as_deref(), &prop.function);
        prop.visit_children_with(self);
    }
}

impl TaintVisitor {
    /// Pre-scan a module for component functions/classes (PR3 #74)
    /// so their props can be seeded when the visitor reaches them,
    /// wherever they are declared.
    pub(in super::super) fn prescan_components(&mut self, module: &swc_core::ecma::ast::Module) {
        let mut scan = ComponentScan::default();
        module.visit_with(&mut scan);
        self.component_spans.extend(scan.component_spans);
        self.component_class_method_spans
            .extend(scan.class_method_spans);
    }

    /// Seed the first parameter of a component function: a `props`
    /// binding or every name bound by a destructured props pattern
    /// carries `component.prop` taint. A renamed parameter (`p`) is
    /// not seeded: it carries no React signal, and the issue seeds
    /// `props.*` only.
    pub(super) fn seed_component_param(&mut self, pat: Option<&Pat>) {
        match pat {
            Some(Pat::Ident(bi)) if bi.id.sym.as_ref() == "props" => {
                self.insert_var("props".to_owned(), COMPONENT_PROP_ORIGIN.to_owned());
            }
            Some(Pat::Object(_)) => {
                if let Some(pat) = pat {
                    for name in pat_bound_names(pat) {
                        self.insert_var(name, COMPONENT_PROP_ORIGIN.to_owned());
                    }
                }
            }
            Some(Pat::Assign(assign)) => self.seed_component_param(Some(&assign.left)),
            _ => {}
        }
    }
}
