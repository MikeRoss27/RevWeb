//! Callable collection: raw function/method/alias shapes found in a module.

use super::super::{Decl, Expr, ModuleDecl, ModuleItem, ParsedModule, Stmt};
use super::{Body, Collected, Raw, MAX_OBJECT_PROPS};
use crate::extractors::metadata::domsinks::ast::{
    assigned_identifiers, member_path, pat_ident_name, span_tuple,
};
use crate::extractors::metadata::domsinks::taint::arguments::arguments_arity;
use swc_core::common::Spanned;
use swc_core::ecma::ast::{
    ArrowFunctionBody, AssignTarget, Class, ClassMember, DefaultDecl, Function, Lit, MethodKind,
    Pat, Prop, PropName, SimpleAssignTarget,
};

fn prop_key(name: &PropName) -> Option<String> {
    match name {
        PropName::Ident(id) => Some(id.sym.to_string()),
        PropName::Str(s) => Some(s.value.to_string_lossy().into_owned()),
        PropName::Num(n) => Some(format!("{}", n.value.trunc())),
        PropName::Computed(computed) => match &*computed.expr {
            Expr::Lit(Lit::Str(s)) => Some(s.value.to_string_lossy().into_owned()),
            _ => None,
        },
        PropName::BigInt(_) => None,
    }
}

fn fn_raw(key: String, function: &Function) -> Raw<'_> {
    Raw {
        key,
        params: function.params.iter().map(|param| &param.pat).collect(),
        arguments_arity: function
            .body
            .as_ref()
            .map_or(0, |body| arguments_arity(&body.stmts)),
        body: Body::Block(
            function
                .body
                .as_ref()
                .map_or(&[][..], |body| body.stmts.as_slice()),
        ),
        span: span_tuple(function.span()),
        is_generator: function.is_generator,
        is_async: function.is_async,
    }
}

fn collect_class<'a>(key: &str, class: &'a Class, out: &mut Collected<'a>) {
    for member in &class.body {
        match member {
            ClassMember::Method(method) if matches!(method.kind, MethodKind::Method) => {
                if let Some(name) = prop_key(&method.key) {
                    out.define(fn_raw(format!("{key}.{name}"), &method.function));
                }
            }
            ClassMember::Constructor(constructor) => {
                out.define(Raw {
                    key: key.to_owned(),
                    arguments_arity: constructor
                        .body
                        .as_ref()
                        .map_or(0, |body| arguments_arity(&body.stmts)),
                    params: constructor
                        .params
                        .iter()
                        .filter_map(|param| match param {
                            swc_core::ecma::ast::ParamOrTsParamProp::Param(param) => {
                                Some(&param.pat)
                            }
                            swc_core::ecma::ast::ParamOrTsParamProp::TsParamProp(_) => None,
                        })
                        .collect(),
                    body: Body::Block(
                        constructor
                            .body
                            .as_ref()
                            .map_or(&[][..], |body| body.stmts.as_slice()),
                    ),
                    span: span_tuple(constructor.span()),
                    is_generator: false,
                    is_async: false,
                });
            }
            ClassMember::ClassProp(prop) => {
                if let (Some(name), Some(value)) = (prop_key(&prop.key), &prop.value) {
                    collect_value(&format!("{key}.{name}"), value, out, 0);
                }
            }
            _ => {}
        }
    }
}

fn collect_value<'a>(key: &str, expr: &'a Expr, out: &mut Collected<'a>, depth: usize) {
    match expr {
        Expr::Paren(paren) => collect_value(key, &paren.expr, out, depth),
        Expr::TsAs(ts) => collect_value(key, &ts.expr, out, depth),
        Expr::TsNonNull(ts) => collect_value(key, &ts.expr, out, depth),
        Expr::TsSatisfies(ts) => collect_value(key, &ts.expr, out, depth),
        Expr::Fn(fn_expr) => out.define(fn_raw(key.to_owned(), &fn_expr.function)),
        Expr::Arrow(arrow) => out.define(Raw {
            key: key.to_owned(),
            arguments_arity: 0,
            params: arrow.params.iter().collect(),
            body: match &*arrow.body {
                ArrowFunctionBody::FunctionBody(block) => Body::Block(&block.stmts),
                ArrowFunctionBody::Expr(expr) => Body::Expr(expr),
            },
            span: span_tuple(arrow.span()),
            is_generator: false,
            is_async: arrow.is_async,
        }),
        Expr::Class(class_expr) => collect_class(key, &class_expr.class, out),
        Expr::Object(object) if depth < 2 => {
            for prop in object.props.iter().take(MAX_OBJECT_PROPS) {
                let swc_core::ecma::ast::PropOrSpread::Prop(prop) = prop else {
                    continue;
                };
                match &**prop {
                    Prop::Method(method) => {
                        if let Some(name) = prop_key(&method.key) {
                            out.define(fn_raw(format!("{key}.{name}"), &method.function));
                        }
                    }
                    Prop::KeyValue(kv) => {
                        if let Some(name) = prop_key(&kv.key) {
                            collect_value(&format!("{key}.{name}"), &kv.value, out, depth + 1);
                        }
                    }
                    Prop::Shorthand(id) => {
                        out.alias(format!("{key}.{}", id.sym), id.sym.to_string());
                    }
                    _ => {}
                }
            }
        }
        Expr::Ident(_) | Expr::Member(_) => {
            if let Some(target) = member_path(expr) {
                out.alias(key.to_owned(), target);
            }
        }
        _ => {}
    }
}

fn is_callable_value(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Fn(_)
            | Expr::Arrow(_)
            | Expr::Object(_)
            | Expr::Class(_)
            | Expr::Ident(_)
            | Expr::Member(_)
            | Expr::Paren(_)
    )
}

fn collect_var<'a>(var: &'a swc_core::ecma::ast::VarDecl, out: &mut Collected<'a>) {
    for decl in &var.decls {
        let Some(init) = &decl.init else { continue };
        if let Some(name) = pat_ident_name(&decl.name) {
            collect_value(&name, init, out, 0);
        } else if let Pat::Object(object) = &decl.name {
            // `const { render } = handlers` / `const { render: r } = handlers`.
            if let Some(source) = member_path(init) {
                for prop in &object.props {
                    match prop {
                        swc_core::ecma::ast::ObjectPatProp::Assign(assign) => {
                            let name = assign.key.id.sym.to_string();
                            out.alias(name.clone(), format!("{source}.{name}"));
                        }
                        swc_core::ecma::ast::ObjectPatProp::KeyValue(kv) => {
                            if let (Some(name), Some(local)) =
                                (prop_key(&kv.key), pat_ident_name(&kv.value))
                            {
                                out.alias(local, format!("{source}.{name}"));
                            }
                        }
                        swc_core::ecma::ast::ObjectPatProp::Rest(_) => {}
                    }
                }
            }
        }
    }
}

fn collect_assign<'a>(assign: &'a swc_core::ecma::ast::AssignExpr, out: &mut Collected<'a>) {
    let target = match &assign.left {
        AssignTarget::Simple(SimpleAssignTarget::Ident(bi)) => Some(bi.id.sym.to_string()),
        AssignTarget::Simple(SimpleAssignTarget::Member(member)) => {
            crate::extractors::metadata::domsinks::ast::member_expr_path(member)
        }
        _ => None,
    };
    let Some(target) = target else {
        for name in assigned_identifiers(&assign.left) {
            out.overwritten.insert(name);
        }
        return;
    };
    if assign.op == swc_core::ecma::ast::AssignOp::Assign && is_callable_value(&assign.right) {
        collect_value(&target, &assign.right, out, 0);
    } else {
        out.overwritten.insert(target);
    }
}

/// Collect callables from a statement list (module top level or a
/// summarized body), recursing into blocks/branches for inner helpers.
pub(super) fn collect_stmts<'a>(stmts: &'a [Stmt], out: &mut Collected<'a>, depth: usize) {
    if depth > 4 {
        return;
    }
    for stmt in stmts {
        match stmt {
            Stmt::Decl(Decl::Fn(function)) => {
                out.define(fn_raw(function.ident.sym.to_string(), &function.function));
            }
            Stmt::Decl(Decl::Class(class)) => {
                collect_class(&class.ident.sym, &class.class, out);
            }
            Stmt::Decl(Decl::Var(var)) => collect_var(var, out),
            Stmt::Expr(expression) => {
                let mut expr = &*expression.expr;
                while let Expr::Paren(paren) = expr {
                    expr = &paren.expr;
                }
                if let Expr::Assign(assign) = expr {
                    collect_assign(assign, out);
                } else if let Expr::Update(update) = expr {
                    if let Some(path) = member_path(&update.arg) {
                        out.overwritten.insert(path);
                    }
                } else if let Expr::Unary(unary) = expr {
                    if unary.op == swc_core::ecma::ast::UnaryOp::Delete {
                        if let Some(path) = member_path(&unary.arg) {
                            out.overwritten.insert(path);
                        }
                    }
                }
            }
            Stmt::Block(block) => collect_stmts(&block.stmts, out, depth + 1),
            Stmt::If(if_stmt) => {
                collect_stmts(std::slice::from_ref(&*if_stmt.cons), out, depth + 1);
                if let Some(alt) = &if_stmt.alt {
                    collect_stmts(std::slice::from_ref(&**alt), out, depth + 1);
                }
            }
            Stmt::Try(try_stmt) => {
                collect_stmts(&try_stmt.block.stmts, out, depth + 1);
                if let Some(handler) = &try_stmt.handler {
                    collect_stmts(&handler.body.stmts, out, depth + 1);
                }
                if let Some(finalizer) = &try_stmt.finalizer {
                    collect_stmts(&finalizer.stmts, out, depth + 1);
                }
            }
            _ => {}
        }
    }
}

pub(super) fn collect_module<'a>(parsed: &ParsedModule<'a>) -> Collected<'a> {
    let mut out = Collected::default();
    for item in &parsed.module.body {
        match item {
            ModuleItem::Stmt(stmt) => collect_stmts(std::slice::from_ref(stmt), &mut out, 0),
            ModuleItem::ModuleDecl(ModuleDecl::ExportDecl(export)) => match &export.decl {
                Decl::Fn(function) => {
                    out.define(fn_raw(function.ident.sym.to_string(), &function.function));
                }
                Decl::Class(class) => collect_class(&class.ident.sym, &class.class, &mut out),
                Decl::Var(var) => collect_var(var, &mut out),
                _ => {}
            },
            ModuleItem::ModuleDecl(ModuleDecl::ExportDefaultExpr(default)) => {
                collect_value("default", &default.expr, &mut out, 0);
            }
            ModuleItem::ModuleDecl(ModuleDecl::ExportDefaultDecl(default)) => match &default.decl {
                DefaultDecl::Fn(fn_expr) => {
                    out.define(fn_raw("default".to_owned(), &fn_expr.function));
                    if let Some(ident) = &fn_expr.ident {
                        out.alias(ident.sym.to_string(), "default".to_owned());
                    }
                }
                DefaultDecl::Class(class_expr) => {
                    collect_class("default", &class_expr.class, &mut out);
                    if let Some(ident) = &class_expr.ident {
                        out.alias(ident.sym.to_string(), "default".to_owned());
                    }
                }
                DefaultDecl::TsInterfaceDecl(_) => {}
            },
            ModuleItem::ModuleDecl(_) => {}
        }
    }
    out
}
