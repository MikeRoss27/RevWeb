use super::{
    exported_locals, locations, BTreeMap, BTreeSet, Decl, ExportValue, Expr, ImportedFunction,
    ModuleDecl, ModuleItem, ParsedModule, Stmt, TaintVisitor, VisitWith,
};
use crate::extractors::metadata::domsinks::ast::{
    assigned_identifiers, live_arms, member_path, pat_bound_names, pat_ident_name, span_tuple,
};
use crate::extractors::metadata::domsinks::taint::{ElemKind, Taint};
use swc_core::common::Spanned;
use swc_core::ecma::ast::{
    ArrowFunctionBody, AssignTarget, Class, ClassMember, DefaultDecl, Function, Lit, MethodKind,
    Pat, Prop, PropName, SimpleAssignTarget,
};
use swc_core::ecma::visit::Visit;

// TECH-4 callable registry. Summaries cover, bounded: top-level (and
// exported) function declarations, arrow/function expressions assigned
// to a name, object-literal methods (nested one level), class methods
// and constructors, member assignments (`handlers.render = …`,
// `exports.render = …`), aliases (`const r = handlers.render`,
// destructured methods) and default exports of any of those shapes.
// Resolution at a call site is by exact name/path, by computed
// dispatch on a known owner (`handlers[type](x)` → union of the
// owner's methods, confidence degraded), or by unique method name on
// an unknown receiver (`obj.render(x)`, `this.render(x)`). A shadowed
// name never resolves; a redefined/overwritten callable is excluded.
// Summaries are param→sink, param→return and source→return, computed
// in bounded passes so mutual recursion and helper chains resolve
// without a call graph. Async functions are summarized like sync
// ones (the returned promise carries the return taint); generators
// are not. What stays unmodeled: `this.*` state across methods,
// closures capturing mutable outer state (captured module variables
// are not seeded), callbacks whose parameter semantics are unknown,
// and prototype assignment through a variable (`Foo.prototype.bar`
// where `Foo` is not a collected class — the member-assignment path
// still registers it under that literal path).

const RESERVED: [&str; 6] = ["document", "location", "window", "self", "eval", "Function"];
const MAX_CALLABLES: usize = 128;
const MAX_INNER_CALLABLES: usize = 32;
const MAX_SUMMARY_PASSES: usize = 3;
const MAX_OBJECT_PROPS: usize = 64;

/// Summaries plus the derived dispatch/method/spans maps a visitor
/// needs to resolve calls.
#[derive(Clone, Default)]
pub(super) struct CallableRegistry {
    pub(super) functions: BTreeMap<String, ImportedFunction>,
    pub(super) dispatch: BTreeMap<String, ImportedFunction>,
    pub(super) methods: BTreeMap<String, ImportedFunction>,
    pub(super) spans: BTreeMap<String, (usize, usize)>,
}

impl CallableRegistry {
    /// Seed a visitor with this registry, merging method summaries
    /// with any already present (imports) as an ambiguous union.
    pub(super) fn seed(&self, visitor: &mut TaintVisitor) {
        for (key, function) in &self.functions {
            visitor.scopes[0].entry(key.clone()).or_insert(None);
            visitor
                .imported_functions
                .entry(key.clone())
                .or_insert_with(|| function.clone());
            visitor.registry_keys.insert(key.clone());
            if let Some(root) = key.split('.').next() {
                visitor.registry_keys.insert(root.to_owned());
            }
        }
        for (owner, function) in &self.dispatch {
            visitor
                .dispatch_functions
                .entry(owner.clone())
                .or_insert_with(|| function.clone());
            visitor.registry_keys.insert(owner.clone());
        }
        for (prop, function) in &self.methods {
            match visitor.method_functions.remove(prop) {
                Some(existing) => {
                    if let Some(union) =
                        ImportedFunction::union_of(vec![existing, function.clone()])
                    {
                        visitor.method_functions.insert(prop.clone(), union);
                    }
                }
                None => {
                    visitor
                        .method_functions
                        .insert(prop.clone(), function.clone());
                }
            }
        }
        for (key, span) in &self.spans {
            visitor.registry_spans.entry(key.clone()).or_insert(*span);
        }
    }
}

enum Body<'a> {
    Block(&'a [Stmt]),
    Expr(&'a Expr),
}

struct Raw<'a> {
    key: String,
    params: Vec<&'a Pat>,
    body: Body<'a>,
    span: (usize, usize),
    is_generator: bool,
    is_async: bool,
}

#[derive(Default)]
struct Collected<'a> {
    raw: Vec<Raw<'a>>,
    aliases: Vec<(String, String)>,
    overwritten: BTreeSet<String>,
    definitions: BTreeMap<String, usize>,
}

impl<'a> Collected<'a> {
    fn define(&mut self, raw: Raw<'a>) {
        *self.definitions.entry(raw.key.clone()).or_insert(0) += 1;
        self.raw.push(raw);
    }
    fn alias(&mut self, key: String, target: String) {
        if key != target {
            *self.definitions.entry(key.clone()).or_insert(0) += 1;
            self.aliases.push((key, target));
        }
    }
}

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
fn collect_stmts<'a>(stmts: &'a [Stmt], out: &mut Collected<'a>, depth: usize) {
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

fn collect_module<'a>(parsed: &ParsedModule<'a>) -> Collected<'a> {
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

fn excluded(key: &str, collected: &Collected) -> bool {
    if collected.definitions.get(key).copied().unwrap_or(0) > 1 {
        return true;
    }
    collected.overwritten.iter().any(|overwritten| {
        key == overwritten
            || key
                .strip_prefix(overwritten)
                .is_some_and(|tail| tail.starts_with('.'))
    })
}

/// Build the registry for one module. `base` carries already-resolved
/// imported summaries, visible inside local bodies; local summaries
/// are computed in bounded passes over each other (mutual recursion,
/// helper chains) with caps on count and body size.
/// Does the module bind a reserved global name at top level
/// (`const location = {…}`, `import document from …`)? Then source/
/// sink recognition inside summaries would judge the local binding
/// as the global, so no summary is trustworthy.
fn module_binds_reserved(parsed: &ParsedModule) -> bool {
    let mut names: Vec<String> = Vec::new();
    for item in &parsed.module.body {
        match item {
            ModuleItem::Stmt(Stmt::Decl(decl))
            | ModuleItem::ModuleDecl(ModuleDecl::ExportDecl(swc_core::ecma::ast::ExportDecl {
                decl,
                ..
            })) => match decl {
                Decl::Fn(function) => names.push(function.ident.sym.to_string()),
                Decl::Class(class) => names.push(class.ident.sym.to_string()),
                Decl::Var(var) => {
                    for decl in &var.decls {
                        names.extend(pat_bound_names(&decl.name));
                    }
                }
                _ => {}
            },
            ModuleItem::ModuleDecl(ModuleDecl::Import(import)) => {
                for specifier in &import.specifiers {
                    names.push(match specifier {
                        swc_core::ecma::ast::ImportSpecifier::Named(spec) => {
                            spec.local.sym.to_string()
                        }
                        swc_core::ecma::ast::ImportSpecifier::Default(default) => {
                            default.local.sym.to_string()
                        }
                        swc_core::ecma::ast::ImportSpecifier::Namespace(namespace) => {
                            namespace.local.sym.to_string()
                        }
                    });
                }
            }
            _ => {}
        }
    }
    names.iter().any(|name| RESERVED.contains(&name.as_str()))
}

pub(super) fn callable_registry(
    parsed: &ParsedModule,
    base: &BTreeMap<String, ImportedFunction>,
    reserved_shadowed: bool,
) -> CallableRegistry {
    if reserved_shadowed || module_binds_reserved(parsed) {
        return CallableRegistry::default();
    }
    let collected = collect_module(parsed);
    let raw: Vec<&Raw> = collected
        .raw
        .iter()
        .filter(|raw| !excluded(&raw.key, &collected))
        .take(MAX_CALLABLES)
        .collect();
    let mut summaries: BTreeMap<String, ImportedFunction> = BTreeMap::new();
    for _ in 0..MAX_SUMMARY_PASSES {
        let helpers = build_registry(&summaries, base, &collected);
        let mut next = BTreeMap::new();
        for raw in &raw {
            if let Some(summary) = summary_of(raw, &helpers, 0) {
                next.insert(raw.key.clone(), summary);
            }
        }
        if next == summaries {
            break;
        }
        summaries = next;
    }
    // Aliases copy the target summary (and its members) under the new
    // name; two passes cover short alias chains.
    for _ in 0..2 {
        for (alias, target) in &collected.aliases {
            if excluded(alias, &collected) || summaries.contains_key(alias) {
                continue;
            }
            let copies: Vec<(String, ImportedFunction)> = summaries
                .iter()
                .filter(|(key, _)| {
                    *key == target
                        || key
                            .strip_prefix(target)
                            .is_some_and(|tail| tail.starts_with('.'))
                })
                .map(|(key, function)| {
                    (format!("{alias}{}", &key[target.len()..]), function.clone())
                })
                .collect();
            for (key, function) in copies {
                summaries.entry(key).or_insert(function);
            }
        }
    }
    build_registry(&summaries, &BTreeMap::new(), &collected)
}

/// Derive dispatch (by owner path) and method (by property name)
/// unions plus spans from a summary map. `base` summaries join the
/// function map for helper visibility but do not create local
/// dispatch/method entries.
fn build_registry(
    summaries: &BTreeMap<String, ImportedFunction>,
    base: &BTreeMap<String, ImportedFunction>,
    collected: &Collected,
) -> CallableRegistry {
    let mut functions = base.clone();
    for (key, function) in summaries {
        functions.insert(key.clone(), function.clone());
    }
    let mut by_owner: BTreeMap<String, Vec<ImportedFunction>> = BTreeMap::new();
    let mut by_prop: BTreeMap<String, Vec<ImportedFunction>> = BTreeMap::new();
    for (key, function) in summaries {
        if let Some((owner, prop)) = key.rsplit_once('.') {
            by_owner
                .entry(owner.to_owned())
                .or_default()
                .push(function.clone());
            by_prop
                .entry(prop.to_owned())
                .or_default()
                .push(function.clone());
        }
    }
    let dispatch = by_owner
        .into_iter()
        .filter_map(|(owner, functions)| {
            ImportedFunction::union_of(functions).map(|union| (owner, union))
        })
        .collect();
    let methods = by_prop
        .into_iter()
        .filter_map(|(prop, functions)| {
            ImportedFunction::union_of(functions).map(|union| (prop, union))
        })
        .collect();
    let spans = collected
        .raw
        .iter()
        .filter(|raw| summaries.contains_key(&raw.key))
        .map(|raw| (raw.key.clone(), raw.span))
        .collect();
    CallableRegistry {
        functions,
        dispatch,
        methods,
        spans,
    }
}

/// Exported summaries: each exported local expands to itself plus its
/// member callables (`export const handlers = {…}` exports
/// `handlers`, `handlers.render`, … for the import side to seed).
pub(super) fn function_exports(
    parsed: &ParsedModule,
    registry: &CallableRegistry,
    imports: &BTreeMap<String, ExportValue>,
) -> BTreeMap<String, ExportValue> {
    let mut result = BTreeMap::new();
    let mut bindings = exported_locals(parsed.module);
    bindings.push(("default".to_owned(), "default".to_owned()));
    for (exported, local) in bindings.into_iter().take(64) {
        for (key, summary) in &registry.functions {
            let Some(suffix) = key
                .strip_prefix(&local)
                .filter(|tail| tail.is_empty() || tail.starts_with('.'))
            else {
                continue;
            };
            if result.len() >= 256 {
                return result;
            }
            let mut summary = summary.clone();
            let mut evidence = BTreeSet::from([parsed.url.to_string()]);
            if let Some(origin) = &summary.returns {
                evidence.extend(locations(origin, parsed, imports));
            }
            summary.locations.clone_from(&evidence);
            result.insert(
                format!("{exported}{suffix}"),
                ExportValue {
                    origin: summary.returns.clone().unwrap_or_default(),
                    locations: evidence,
                    function: Some(summary),
                },
            );
        }
    }
    result
}

/// Summary of one callable. `depth` 0 also summarizes callables
/// declared inside the body; those do not nest further. A body that
/// analyzes cleanly yields an (possibly empty) summary — the verdict
/// that its result is clean; a body with unmodeled statements yields
/// none, leaving callers on generic propagation.
fn summary_of(raw: &Raw, helpers: &CallableRegistry, depth: usize) -> Option<ImportedFunction> {
    if raw.is_generator || raw.params.len() > 16 {
        return None;
    }
    if let Body::Block(stmts) = &raw.body {
        if stmts.len() > 64 {
            return None;
        }
    }
    let mut helpers = helpers.clone();
    if depth == 0 {
        if let Body::Block(stmts) = &raw.body {
            let mut inner = Collected::default();
            collect_stmts(stmts, &mut inner, 0);
            let inner_raw: Vec<&Raw> = inner
                .raw
                .iter()
                .filter(|candidate| candidate.key != raw.key && !excluded(&candidate.key, &inner))
                .take(MAX_INNER_CALLABLES)
                .collect();
            // Two passes so inner helpers can call each other.
            let mut inner_summaries: BTreeMap<String, ImportedFunction> = BTreeMap::new();
            for _ in 0..2 {
                let mut merged = helpers.clone();
                for (key, function) in &inner_summaries {
                    merged.functions.insert(key.clone(), function.clone());
                }
                let mut next = BTreeMap::new();
                for candidate in &inner_raw {
                    if let Some(summary) = summary_of(candidate, &merged, 1) {
                        next.insert(candidate.key.clone(), summary);
                    }
                }
                if next == inner_summaries {
                    break;
                }
                inner_summaries = next;
            }
            for (key, function) in inner_summaries {
                helpers.functions.insert(key, function);
            }
            // Inner object/class methods join dispatch/method maps.
            let inner_registry = build_registry(&helpers.functions, &BTreeMap::new(), &inner);
            helpers.dispatch.extend(inner_registry.dispatch);
            helpers.methods.extend(inner_registry.methods);
            helpers.spans.extend(inner_registry.spans);
        }
    }
    let (visitor, returned, returned_element) = analyze_body(raw, &helpers)?;
    let mut summary = ImportedFunction {
        is_async: raw.is_async,
        returns_element: returned_element.flatten(),
        ..ImportedFunction::default()
    };
    if let Some(taint) = returned {
        let mut param_flow = None;
        for index in 0..raw.params.len() {
            let marker = format!("\0module-parameter-{index}");
            if let Some(suffix) = taint.origin.strip_prefix(&marker) {
                if suffix.is_empty() || suffix.starts_with(" -> ") {
                    param_flow = Some((
                        index,
                        suffix.to_owned(),
                        taint.html_safe,
                        taint.nav_safe,
                        taint.attr_safe,
                    ));
                }
            }
        }
        match param_flow {
            Some(flow) => summary.param_returns.push(flow),
            None if !taint.origin.contains('\0') => {
                summary.returns = Some(taint.origin);
                summary.returns_html_safe = taint.html_safe;
                summary.returns_attr_safe = taint.attr_safe;
                summary.returns_nav_safe = taint.nav_safe;
            }
            None => {}
        }
    }
    for ((trace, _), context) in visitor.traces.into_iter().zip(visitor.trace_contexts) {
        let Some((origin, sink)) = trace
            .strip_prefix("DOM XSS: ")
            .and_then(|flow| flow.rsplit_once(" -> "))
        else {
            continue;
        };
        for index in 0..raw.params.len() {
            let marker = format!("\0module-parameter-{index}");
            if let Some(suffix) = origin.strip_prefix(&marker) {
                if suffix.is_empty() || suffix.starts_with(" -> ") {
                    let entry = (index, suffix.to_owned(), sink.to_owned(), context);
                    if !summary.sinks.contains(&entry) {
                        summary.sinks.push(entry);
                    }
                }
            }
        }
    }
    Some(summary)
}

#[allow(clippy::option_option, clippy::too_many_lines)] // three-state return verdict
fn analyze_body(
    raw: &Raw,
    helpers: &CallableRegistry,
) -> Option<(TaintVisitor, Option<Taint>, Option<Option<ElemKind>>)> {
    let mut visitor = TaintVisitor::new();
    visitor.module_calls_only = true;
    // Helpers are visible except the callable itself (recursion is
    // bounded by the summary passes, not by self-reference).
    let mut visible = helpers.clone();
    visible.functions.remove(&raw.key);
    visible.seed(&mut visitor);
    // Captured module variables can be mutated by other exports. Only local
    // bindings and direct global sources participate in function summaries.
    let mut mutations = Mutations::default();
    match &raw.body {
        Body::Block(stmts) => {
            for stmt in *stmts {
                stmt.visit_with(&mut mutations);
            }
        }
        Body::Expr(expr) => expr.visit_with(&mut mutations),
    }
    if RESERVED.iter().any(|name| mutations.0.contains(*name)) {
        return None;
    }
    visitor.scopes.push(BTreeMap::new());
    for (index, param) in raw.params.iter().enumerate() {
        for name in pat_bound_names(param) {
            if RESERVED.contains(&name.as_str()) {
                return None;
            }
            // Destructured event plumbing is not attacker text.
            if matches!(name.as_str(), "origin" | "source" | "ports") {
                visitor.scopes.last_mut()?.insert(name, None);
            } else {
                visitor.insert_var(name, format!("\0module-parameter-{index}"));
            }
        }
    }
    let mut returned = None;
    // Outer `None` = no return seen yet; inner = that return's
    // element kind verdict (PR3 #73 helper returning an element).
    let mut returned_element: Option<Option<ElemKind>> = None;
    match &raw.body {
        Body::Expr(expr) => {
            expr.visit_with(&mut visitor);
            returned = visitor.classify(expr);
            returned_element = Some(visitor.element_kind_of(expr));
        }
        Body::Block(stmts) => {
            let last = stmts.len().saturating_sub(1);
            for (index, statement) in stmts.iter().enumerate() {
                // A top-level `return` must end the body; branches may return early.
                if matches!(statement, Stmt::Return(_)) && index != last {
                    return None;
                }
                apply_statement(
                    &mut visitor,
                    statement,
                    &mut returned,
                    &mut returned_element,
                )?;
            }
        }
    }
    if visitor.traces.len() > 32 {
        return None;
    }
    Some((visitor, returned, returned_element))
}

/// Apply one statement of a summarized function body. `None` makes the
/// whole summary unavailable (unmodeled control flow).
#[allow(clippy::option_option, clippy::too_many_lines)] // exhaustive statement forms
fn apply_statement(
    visitor: &mut TaintVisitor,
    statement: &Stmt,
    returned: &mut Option<Taint>,
    returned_element: &mut Option<Option<ElemKind>>,
) -> Option<()> {
    match statement {
        Stmt::Decl(Decl::Var(var)) => {
            for decl in &var.decls {
                for name in pat_bound_names(&decl.name) {
                    if RESERVED.contains(&name.as_str()) {
                        return None;
                    }
                }
            }
            statement.visit_with(visitor);
        }
        Stmt::Expr(_) | Stmt::Empty(_) | Stmt::Throw(_) | Stmt::Decl(Decl::Class(_)) => {
            statement.visit_with(visitor);
        }
        // Helper declarations are summarized separately; a name that
        // collides with a reserved global is not.
        Stmt::Decl(Decl::Fn(function)) if !RESERVED.contains(&function.ident.sym.as_ref()) => {
            statement.visit_with(visitor);
        }
        Stmt::Return(ret) => {
            if returned.is_none() {
                *returned = ret.arg.as_deref().and_then(|expr| visitor.classify(expr));
            }
            let kind = ret
                .arg
                .as_deref()
                .and_then(|expr| visitor.element_kind_of(expr));
            *returned_element = Some(match *returned_element {
                None => kind,
                Some(previous) => ElemKind::merge(previous, kind),
            });
        }
        Stmt::Block(block) => {
            for inner in &block.stmts {
                apply_statement(visitor, inner, returned, returned_element)?;
            }
        }
        Stmt::If(branches) => {
            merge_arms(
                visitor,
                live_arms(branches).into_iter().collect(),
                returned,
                returned_element,
            )?;
        }
        // A loop body may run zero or more times; one pass with a may-taint merge
        // against the skipped path is enough for a flat taint map.
        Stmt::For(looped) => {
            merge_arms(
                visitor,
                vec![Some(&*looped.body), None],
                returned,
                returned_element,
            )?;
        }
        Stmt::While(looped) => {
            merge_arms(
                visitor,
                vec![Some(&*looped.body), None],
                returned,
                returned_element,
            )?;
        }
        Stmt::DoWhile(looped) => {
            merge_arms(
                visitor,
                vec![Some(&*looped.body), None],
                returned,
                returned_element,
            )?;
        }
        Stmt::ForIn(looped) => {
            merge_arms(
                visitor,
                vec![Some(&*looped.body), None],
                returned,
                returned_element,
            )?;
        }
        Stmt::ForOf(looped) => {
            merge_arms(
                visitor,
                vec![Some(&*looped.body), None],
                returned,
                returned_element,
            )?;
        }
        Stmt::Try(try_stmt) => {
            // Block arms are applied statement-wise via a may-taint
            // merge over each block's statements.
            merge_block_arms(
                visitor,
                &[
                    Some(try_stmt.block.stmts.as_slice()),
                    try_stmt
                        .handler
                        .as_ref()
                        .map(|handler| handler.body.stmts.as_slice()),
                ],
                returned,
                returned_element,
            )?;
            if let Some(finalizer) = &try_stmt.finalizer {
                for inner in &finalizer.stmts {
                    apply_statement(visitor, inner, returned, returned_element)?;
                }
            }
        }
        Stmt::Switch(switch) => {
            let arms: Vec<Option<&[Stmt]>> = switch
                .cases
                .iter()
                .map(|case| Some(case.cons.as_slice()))
                .chain([None])
                .collect();
            merge_block_arms(visitor, &arms, returned, returned_element)?;
        }
        Stmt::Labeled(labeled) => {
            apply_statement(visitor, &labeled.body, returned, returned_element)?;
        }
        _ => return None,
    }
    Some(())
}

/// May-taint merge over statement arms: a binding tainted before the
/// construct or in any arm stays tainted, and the first tainted
/// `return` wins.
#[allow(clippy::option_option)]
fn merge_arms(
    visitor: &mut TaintVisitor,
    arms: Vec<Option<&Stmt>>,
    returned: &mut Option<Taint>,
    returned_element: &mut Option<Option<ElemKind>>,
) -> Option<()> {
    let base = visitor.scopes.last()?.clone();
    let mut merged = base.clone();
    for arm in arms {
        *visitor.scopes.last_mut()? = base.clone();
        if let Some(arm) = arm {
            apply_statement(visitor, arm, returned, returned_element)?;
        }
        for (name, origin) in visitor.scopes.last()? {
            let slot = merged.entry(name.clone()).or_insert(None);
            if slot.is_none() {
                slot.clone_from(origin);
            }
        }
    }
    *visitor.scopes.last_mut()? = merged;
    Some(())
}

#[allow(clippy::option_option)]
fn merge_block_arms(
    visitor: &mut TaintVisitor,
    arms: &[Option<&[Stmt]>],
    returned: &mut Option<Taint>,
    returned_element: &mut Option<Option<ElemKind>>,
) -> Option<()> {
    let base = visitor.scopes.last()?.clone();
    let mut merged = base.clone();
    for arm in arms {
        *visitor.scopes.last_mut()? = base.clone();
        if let Some(stmts) = arm {
            for stmt in *stmts {
                apply_statement(visitor, stmt, returned, returned_element)?;
            }
        }
        for (name, origin) in visitor.scopes.last()? {
            let slot = merged.entry(name.clone()).or_insert(None);
            if slot.is_none() {
                slot.clone_from(origin);
            }
        }
    }
    *visitor.scopes.last_mut()? = merged;
    Some(())
}

#[derive(Default)]
struct Mutations(BTreeSet<String>);
impl Visit for Mutations {
    fn visit_assign_expr(&mut self, assign: &swc_core::ecma::ast::AssignExpr) {
        // `obj.prop = v` writes a property and does not rebind `obj`.
        if !matches!(
            &assign.left,
            AssignTarget::Simple(SimpleAssignTarget::Member(_))
        ) {
            self.0.extend(assigned_identifiers(&assign.left));
        }
        assign.visit_children_with(self);
    }
    fn visit_update_expr(&mut self, update: &swc_core::ecma::ast::UpdateExpr) {
        if let Expr::Ident(id) = &*update.arg {
            self.0.insert(id.sym.to_string());
        }
        update.visit_children_with(self);
    }
    fn visit_function(&mut self, _function: &Function) {}
    fn visit_arrow_expr(&mut self, _arrow: &swc_core::ecma::ast::ArrowExpr) {}
}
