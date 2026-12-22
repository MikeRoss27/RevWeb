//! Unverified-caller tier (PR3 #76): a top-level or exported function
//! that is never called (or otherwise referenced) in its own file may
//! still be called from outside it — another script block, an inline
//! handler, an importer — with attacker-controlled arguments. Its
//! parameters are therefore seeded with the
//! `function parameter (unverified caller)` origin at the
//! `Tier::Unverified` level, so a traced parameter-to-sink path is a
//! `Low` candidate, measured separately from verified flows and never
//! pooled with them.
//!
//! Deliberate boundaries, each covered by tests:
//! - Only top-level declarations, top-level `const`/`let`/`var`
//!   arrows/function expressions, `export`/`export default` forms and
//!   `exports.x` / `module.exports[.x]` / `window.x` / `self.x` /
//!   `globalThis.x` assignments are candidates. Nested functions,
//!   callbacks passed as arguments, object/class methods and
//!   getters/setters are not: their caller is in-file or a receiver
//!   the summary registry already models.
//! - Any in-file reference outside the function's own body (a call, a
//!   callback registration, an alias, a JSX tag) disqualifies it,
//!   even a call with literal arguments only and even when the
//!   function is also exported: the in-file caller is the evidence
//!   available, and #75's summaries report the verified call sites.
//!   Recursion inside its own body does not disqualify it.
//! - In a file that is recognisably a module (it has `import`/
//!   `export` declarations or `CommonJS` `exports` assignments), a
//!   plain top-level function that is not exported is module-private
//!   dead code when never called, not an unverified caller surface.
//!   In a classic script a top-level function is a global, so it is a
//!   candidate without an export marker.
//! - A redefined, reassigned, updated or deleted binding is not a
//!   candidate: which body an external caller would reach is unclear.
//! - Generators are excluded (their body does not run on call),
//!   matching the summary registry.
//! - Reference detection is name-based: a use of the same spelling
//!   bound by an inner parameter/local (shadowing) also
//!   disqualifies the candidate. That is a conservative miss, never
//!   a false candidate.

use super::super::ast::{assigned_identifiers, member_expr_path, member_path, span_tuple};
use super::{Taint, TaintVisitor, UNVERIFIED_CALLER_ORIGIN};
use std::collections::{BTreeMap, BTreeSet};
use swc_core::common::Spanned;
use swc_core::ecma::ast::{
    ArrowExpr, AssignExpr, AssignTarget, Decl, DefaultDecl, ExportSpecifier, Expr, Function,
    Module, ModuleDecl, ModuleExportName, ModuleItem, Pat, SimpleAssignTarget, Stmt, UnaryOp,
    UpdateExpr, VarDecl,
};
use swc_core::ecma::visit::{Visit, VisitWith};

/// Cap on seeded candidates per file, mirroring the callable
/// registry's bound so a generated bundle cannot blow up the pass.
const MAX_UNVERIFIED_CANDIDATES: usize = 128;

#[derive(Clone)]
struct Candidate {
    /// Binding name or member path an in-file reference would use;
    /// `None` for an anonymous default export (uncallable in-file).
    key: Option<String>,
    span: (usize, usize),
    exported: bool,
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

/// Span of a non-generator function/arrow literal, if `expr` is one.
fn candidate_span(expr: &Expr) -> Option<(usize, usize)> {
    match unwrap_expr(expr) {
        Expr::Fn(fn_expr) if !fn_expr.function.is_generator => {
            Some(span_tuple(fn_expr.function.span()))
        }
        Expr::Arrow(arrow) => Some(span_tuple(arrow.span())),
        _ => None,
    }
}

fn function_span(function: &Function) -> Option<(usize, usize)> {
    (!function.is_generator).then(|| span_tuple(function.span()))
}

/// Is this member path an external-caller surface (`exports.x`,
/// `module.exports`, `module.exports.x`, `window.x`, ...)?
fn is_external_path(path: &str) -> bool {
    let root = path.split('.').next().unwrap_or(path);
    matches!(root, "exports" | "window" | "self" | "globalThis")
        || path == "module.exports"
        || path.starts_with("module.exports.")
}

fn is_cjs_path(path: &str) -> bool {
    path == "exports"
        || path.starts_with("exports.")
        || path == "module.exports"
        || path.starts_with("module.exports.")
}

struct Collected {
    candidates: Vec<Candidate>,
    /// Top-level binding name -> declaration count (imports included).
    top_bindings: BTreeMap<String, usize>,
    exported_names: BTreeSet<String>,
    is_module: bool,
    is_cjs: bool,
}

impl Collected {
    fn bind(&mut self, name: &str) {
        *self.top_bindings.entry(name.to_owned()).or_insert(0) += 1;
    }

    fn collect_var(&mut self, var: &VarDecl, exported: bool) {
        for decl in &var.decls {
            for name in super::super::ast::pat_bound_names(&decl.name) {
                self.bind(&name);
            }
            if let (Pat::Ident(bi), Some(init)) = (&decl.name, &decl.init) {
                if let Some(span) = candidate_span(init) {
                    self.candidates.push(Candidate {
                        key: Some(bi.id.sym.to_string()),
                        span,
                        exported,
                    });
                }
            }
        }
    }

    fn collect_decl(&mut self, decl: &Decl, exported: bool) {
        match decl {
            Decl::Fn(function) => {
                self.bind(function.ident.sym.as_ref());
                if let Some(span) = function_span(&function.function) {
                    self.candidates.push(Candidate {
                        key: Some(function.ident.sym.to_string()),
                        span,
                        exported,
                    });
                }
            }
            Decl::Var(var) => self.collect_var(var, exported),
            Decl::Class(class) => self.bind(class.ident.sym.as_ref()),
            _ => {}
        }
    }

    /// Top-level assignment of a function literal: `render = fn`,
    /// `exports.render = fn`, `module.exports = fn`, `window.render = fn`.
    fn collect_assign(&mut self, assign: &AssignExpr) {
        if assign.op != swc_core::ecma::ast::AssignOp::Assign {
            return;
        }
        let key = match &assign.left {
            AssignTarget::Simple(SimpleAssignTarget::Ident(bi)) => Some(bi.id.sym.to_string()),
            AssignTarget::Simple(SimpleAssignTarget::Member(member)) => {
                member_expr_path(member).filter(|path| is_external_path(path))
            }
            _ => None,
        };
        let Some(key) = key else { return };
        if is_cjs_path(&key) {
            self.is_cjs = true;
        }
        if let Some(span) = candidate_span(&assign.right) {
            self.candidates.push(Candidate {
                exported: is_external_path(&key),
                key: Some(key),
                span,
            });
            return;
        }
        // `module.exports = { render, show: (data) => ... }`: the
        // shorthand binding is exported, and a function-valued
        // property is an external-caller surface under its path.
        if matches!(key.as_str(), "module.exports" | "exports") {
            if let Expr::Object(object) = unwrap_expr(&assign.right) {
                for prop in &object.props {
                    let swc_core::ecma::ast::PropOrSpread::Prop(prop) = prop else {
                        continue;
                    };
                    match &**prop {
                        swc_core::ecma::ast::Prop::Shorthand(id) => {
                            self.exported_names.insert(id.sym.to_string());
                        }
                        swc_core::ecma::ast::Prop::KeyValue(kv) => {
                            let name = match &kv.key {
                                swc_core::ecma::ast::PropName::Ident(id) => {
                                    Some(id.sym.to_string())
                                }
                                swc_core::ecma::ast::PropName::Str(value) => {
                                    Some(value.value.to_string_lossy().into_owned())
                                }
                                _ => None,
                            };
                            if let (Some(name), Some(span)) = (name, candidate_span(&kv.value)) {
                                self.candidates.push(Candidate {
                                    key: Some(format!("{key}.{name}")),
                                    span,
                                    exported: true,
                                });
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

fn export_orig_name(name: &ModuleExportName) -> String {
    match name {
        ModuleExportName::Ident(id) => id.sym.to_string(),
        ModuleExportName::Str(value) => value.value.to_string_lossy().into_owned(),
    }
}

fn collect(module: &Module) -> Collected {
    let mut out = Collected {
        candidates: Vec::new(),
        top_bindings: BTreeMap::new(),
        exported_names: BTreeSet::new(),
        is_module: false,
        is_cjs: false,
    };
    for item in &module.body {
        match item {
            ModuleItem::Stmt(Stmt::Decl(decl)) => out.collect_decl(decl, false),
            ModuleItem::Stmt(Stmt::Expr(expression)) => {
                if let Expr::Assign(assign) = unwrap_expr(&expression.expr) {
                    out.collect_assign(assign);
                }
            }
            ModuleItem::ModuleDecl(ModuleDecl::Import(import)) => {
                out.is_module = true;
                for specifier in &import.specifiers {
                    let local = match specifier {
                        swc_core::ecma::ast::ImportSpecifier::Named(named) => {
                            named.local.sym.as_ref()
                        }
                        swc_core::ecma::ast::ImportSpecifier::Default(default) => {
                            default.local.sym.as_ref()
                        }
                        swc_core::ecma::ast::ImportSpecifier::Namespace(namespace) => {
                            namespace.local.sym.as_ref()
                        }
                    };
                    out.bind(local);
                }
            }
            ModuleItem::ModuleDecl(ModuleDecl::ExportDecl(export)) => {
                out.is_module = true;
                out.collect_decl(&export.decl, true);
            }
            ModuleItem::ModuleDecl(ModuleDecl::ExportNamed(named)) => {
                out.is_module = true;
                if named.src.is_none() {
                    for specifier in &named.specifiers {
                        if let ExportSpecifier::Named(spec) = specifier {
                            out.exported_names.insert(export_orig_name(&spec.orig));
                        }
                    }
                }
            }
            ModuleItem::ModuleDecl(ModuleDecl::ExportDefaultDecl(default)) => {
                out.is_module = true;
                if let DefaultDecl::Fn(fn_expr) = &default.decl {
                    if let Some(ident) = &fn_expr.ident {
                        out.bind(ident.sym.as_ref());
                    }
                    if let Some(span) = function_span(&fn_expr.function) {
                        out.candidates.push(Candidate {
                            key: fn_expr.ident.as_ref().map(|id| id.sym.to_string()),
                            span,
                            exported: true,
                        });
                    }
                }
            }
            ModuleItem::ModuleDecl(ModuleDecl::ExportDefaultExpr(default)) => {
                out.is_module = true;
                // `export default { render }` exports the binding.
                if let Expr::Object(object) = unwrap_expr(&default.expr) {
                    for prop in &object.props {
                        if let swc_core::ecma::ast::PropOrSpread::Prop(prop) = prop {
                            if let swc_core::ecma::ast::Prop::Shorthand(id) = &**prop {
                                out.exported_names.insert(id.sym.to_string());
                            }
                        }
                    }
                }
                if let Some(span) = candidate_span(&default.expr) {
                    let key = match unwrap_expr(&default.expr) {
                        Expr::Fn(fn_expr) => fn_expr.ident.as_ref().map(|id| id.sym.to_string()),
                        _ => None,
                    };
                    out.candidates.push(Candidate {
                        key,
                        span,
                        exported: true,
                    });
                }
            }
            ModuleItem::ModuleDecl(_) => out.is_module = true,
            ModuleItem::Stmt(_) => {}
        }
    }
    out
}

/// In-file references and overwrites, by binding name / member path,
/// with the span of each occurrence so references inside a
/// candidate's own body (recursion) can be ignored for that
/// candidate.
#[derive(Default)]
struct Uses {
    /// Candidate keys worth recording; every other reference in a
    /// large bundle is ignored without allocating.
    keys: BTreeSet<String>,
    references: Vec<(String, (usize, usize))>,
    overwrites: Vec<(String, (usize, usize))>,
}

impl Uses {
    fn reference(&mut self, name: &str, span: (usize, usize)) {
        if self.keys.contains(name) {
            self.references.push((name.to_owned(), span));
        }
    }

    fn overwrite(&mut self, name: String, span: (usize, usize)) {
        if self.keys.contains(&name) {
            self.overwrites.push((name, span));
        }
    }

    /// Visit an exported object literal (`module.exports = { render }`,
    /// `export default { render }`): shorthand properties export the
    /// binding rather than referencing it as a caller would.
    fn visit_export_object(&mut self, expr: &Expr) {
        let Expr::Object(object) = unwrap_expr(expr) else {
            expr.visit_with(self);
            return;
        };
        for prop in &object.props {
            match prop {
                swc_core::ecma::ast::PropOrSpread::Spread(spread) => {
                    spread.expr.visit_with(self);
                }
                swc_core::ecma::ast::PropOrSpread::Prop(prop) => match &**prop {
                    swc_core::ecma::ast::Prop::Shorthand(_) => {}
                    other => other.visit_with(self),
                },
            }
        }
    }
}

impl Visit for Uses {
    fn visit_ident(&mut self, id: &swc_core::ecma::ast::Ident) {
        self.reference(id.sym.as_ref(), span_tuple(id.span()));
    }

    // Binding occurrences are not references.
    fn visit_binding_ident(&mut self, _: &swc_core::ecma::ast::BindingIdent) {}

    // Property keys are not references, except computed keys.
    fn visit_prop_name(&mut self, name: &swc_core::ecma::ast::PropName) {
        if let swc_core::ecma::ast::PropName::Computed(computed) = name {
            computed.expr.visit_with(self);
        }
    }

    fn visit_private_name(&mut self, _: &swc_core::ecma::ast::PrivateName) {}

    fn visit_member_expr(&mut self, member: &swc_core::ecma::ast::MemberExpr) {
        if self.keys.iter().any(|key| key.contains('.')) {
            if let Some(path) = member_expr_path(member) {
                self.reference(&path, span_tuple(member.span()));
            }
        }
        member.obj.visit_with(self);
        if let swc_core::ecma::ast::MemberProp::Computed(computed) = &member.prop {
            computed.expr.visit_with(self);
        }
    }

    fn visit_fn_decl(&mut self, decl: &swc_core::ecma::ast::FnDecl) {
        decl.function.visit_with(self);
    }

    fn visit_fn_expr(&mut self, expr: &swc_core::ecma::ast::FnExpr) {
        expr.function.visit_with(self);
    }

    fn visit_class_decl(&mut self, decl: &swc_core::ecma::ast::ClassDecl) {
        decl.class.visit_with(self);
    }

    fn visit_class_expr(&mut self, expr: &swc_core::ecma::ast::ClassExpr) {
        expr.class.visit_with(self);
    }

    fn visit_import_decl(&mut self, _: &swc_core::ecma::ast::ImportDecl) {}

    fn visit_named_export(&mut self, _: &swc_core::ecma::ast::NamedExport) {}

    fn visit_export_default_expr(&mut self, export: &swc_core::ecma::ast::ExportDefaultExpr) {
        // `export default render` exports the binding; it is not a
        // call. `export default render()` is.
        if member_path(unwrap_expr(&export.expr)).is_none() {
            self.visit_export_object(&export.expr);
        }
    }

    fn visit_labeled_stmt(&mut self, stmt: &swc_core::ecma::ast::LabeledStmt) {
        stmt.body.visit_with(self);
    }

    fn visit_break_stmt(&mut self, _: &swc_core::ecma::ast::BreakStmt) {}

    fn visit_continue_stmt(&mut self, _: &swc_core::ecma::ast::ContinueStmt) {}

    fn visit_jsx_element_name(&mut self, name: &swc_core::ecma::ast::JSXElementName) {
        if let swc_core::ecma::ast::JSXElementName::Ident(id) = name {
            self.reference(id.sym.as_ref(), span_tuple(id.span()));
        }
    }

    fn visit_jsx_attr_name(&mut self, _: &swc_core::ecma::ast::JSXAttrName) {}

    // Type positions are not runtime references.
    fn visit_ts_type(&mut self, _: &swc_core::ecma::ast::TsType) {}

    fn visit_assign_expr(&mut self, assign: &AssignExpr) {
        // The target is an overwrite (or the candidate's own
        // definition, filtered by span later), not a reference;
        // computed parts of the target are references.
        match &assign.left {
            AssignTarget::Simple(SimpleAssignTarget::Ident(bi)) => {
                self.overwrite(bi.id.sym.to_string(), span_tuple(assign.span()));
            }
            AssignTarget::Simple(SimpleAssignTarget::Member(member)) => {
                if let Some(path) = member_expr_path(member) {
                    self.overwrite(path, span_tuple(assign.span()));
                }
                member.obj.visit_with(self);
                if let swc_core::ecma::ast::MemberProp::Computed(computed) = &member.prop {
                    computed.expr.visit_with(self);
                }
            }
            _ => {
                for name in assigned_identifiers(&assign.left) {
                    self.overwrite(name, span_tuple(assign.span()));
                }
                assign.left.visit_with(self);
            }
        }
        let export_object = matches!(
            &assign.left,
            AssignTarget::Simple(SimpleAssignTarget::Member(member))
                if member_expr_path(member)
                    .is_some_and(|path| matches!(path.as_str(), "module.exports" | "exports"))
        );
        if export_object {
            self.visit_export_object(&assign.right);
        } else {
            assign.right.visit_with(self);
        }
    }

    fn visit_update_expr(&mut self, update: &UpdateExpr) {
        if let Some(path) = member_path(&update.arg) {
            self.overwrite(path, span_tuple(update.span()));
        }
        update.arg.visit_with(self);
    }

    fn visit_unary_expr(&mut self, unary: &swc_core::ecma::ast::UnaryExpr) {
        if unary.op == UnaryOp::Delete {
            if let Some(path) = member_path(&unary.arg) {
                self.overwrite(path, span_tuple(unary.span()));
                return;
            }
        }
        unary.visit_children_with(self);
    }
}

fn inside(span: (usize, usize), outer: (usize, usize)) -> bool {
    outer.0 <= span.0 && span.1 <= outer.1
}

impl TaintVisitor {
    /// Pre-scan a module for unverified-caller candidates (PR3 #76)
    /// so their parameters can be seeded when the visitor reaches
    /// them, wherever they are declared.
    pub(in super::super) fn prescan_unverified(&mut self, module: &Module) {
        let collected = collect(module);
        let mut uses = Uses {
            keys: collected
                .candidates
                .iter()
                .filter_map(|candidate| candidate.key.clone())
                .collect(),
            ..Uses::default()
        };
        module.visit_with(&mut uses);
        let mut definitions: BTreeMap<&str, usize> = BTreeMap::new();
        for candidate in &collected.candidates {
            if let Some(key) = &candidate.key {
                *definitions.entry(key.as_str()).or_insert(0) += 1;
            }
        }
        let mut accepted = 0usize;
        for candidate in &collected.candidates {
            if accepted >= MAX_UNVERIFIED_CANDIDATES {
                break;
            }
            let exported = candidate.exported
                || candidate
                    .key
                    .as_ref()
                    .is_some_and(|key| collected.exported_names.contains(key));
            if (collected.is_module || collected.is_cjs) && !exported {
                continue;
            }
            if let Some(key) = &candidate.key {
                // Redefined at top level, or bound by another
                // top-level declaration/import of the same name.
                if definitions.get(key.as_str()).copied().unwrap_or(0) > 1 {
                    continue;
                }
                if !key.contains('.') && collected.top_bindings.get(key).copied().unwrap_or(0) > 1 {
                    continue;
                }
                let referenced = uses
                    .references
                    .iter()
                    .any(|(name, span)| name == key && !inside(*span, candidate.span));
                if referenced {
                    continue;
                }
                // An overwrite whose span contains the candidate is
                // its own definition assignment; any other overwrite
                // of the binding disqualifies it.
                let overwritten = uses.overwrites.iter().any(|(name, span)| {
                    name == key && !inside(candidate.span, *span) && !inside(*span, candidate.span)
                });
                if overwritten {
                    continue;
                }
            }
            self.unverified_spans.insert(candidate.span);
            accepted += 1;
        }
    }

    /// Seed every parameter of an unverified-caller candidate with
    /// the unverified origin. Runs before component/handler/IIFE
    /// seeding so a stronger label wins for the same parameter.
    pub(super) fn seed_unverified_params(&mut self, span: (usize, usize), params: &[Pat]) {
        if !self.unverified_spans.contains(&span) {
            return;
        }
        for param in params {
            for name in super::super::ast::pat_bound_names(param) {
                self.insert_taint(
                    name,
                    Taint::from_origin(UNVERIFIED_CALLER_ORIGIN.to_owned()),
                );
            }
        }
    }

    /// Arrow form of [`Self::seed_unverified_params`].
    pub(super) fn seed_unverified_arrow(&mut self, arrow: &ArrowExpr) {
        self.seed_unverified_params(span_tuple(arrow.span()), &arrow.params);
    }
}
