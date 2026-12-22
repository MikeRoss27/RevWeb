//! Callable summarization: param/source flows of one collected callable.

use super::super::{
    BTreeMap, BTreeSet, Decl, Expr, ImportedFunction, Stmt, TaintVisitor, VisitWith,
};
use super::collect::collect_stmts;
use super::{
    build_registry, excluded, Body, CallableRegistry, Collected, Raw, MAX_INNER_CALLABLES, RESERVED,
};
use crate::extractors::metadata::domsinks::ast::{
    assigned_identifiers, live_arms, pat_bound_names,
};
use crate::extractors::metadata::domsinks::taint::{ElemKind, Taint};
use swc_core::ecma::ast::{AssignTarget, Function, SimpleAssignTarget};
use swc_core::ecma::visit::Visit;

mod capture;

/// Summary of one callable. `depth` 0 also summarizes callables
/// declared inside the body; those do not nest further. A body that
/// analyzes cleanly yields an (possibly empty) summary — the verdict
/// that its result is clean; a body with unmodeled statements yields
/// none, leaving callers on generic propagation.
/// Declared parameters plus any `arguments[i]` positions the body
/// reads directly (PR3 #75): `function show() { sink(arguments[0]) }`
/// still summarizes as parameter 0 reaching the sink.
fn effective_arity(raw: &Raw) -> usize {
    raw.params.len().max(raw.arguments_arity).min(16)
}

fn merge_inner_helpers(raw: &Raw, helpers: &mut CallableRegistry) {
    let Body::Block(stmts) = &raw.body else {
        return;
    };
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

pub(super) fn summary_of(
    raw: &Raw,
    helpers: &CallableRegistry,
    depth: usize,
) -> Option<ImportedFunction> {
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
        merge_inner_helpers(raw, &mut helpers);
    }
    let (mut visitor, returned, returned_element) = analyze_body(raw, &helpers)?;
    // Closure-capture flows (PR3 #75): an invoked nested callback
    // sinking a captured parameter is a param-to-sink flow of this
    // callable, exactly like a direct sink in its body.
    let mut capture_helpers = helpers.clone();
    capture_helpers.functions.remove(&raw.key);
    capture::append_capture_traces(raw, &capture_helpers, &mut visitor);
    let mut summary = ImportedFunction {
        is_async: raw.is_async,
        returns_element: returned_element.flatten(),
        ..ImportedFunction::default()
    };
    if let Some(taint) = returned {
        let mut param_flow = None;
        for index in 0..effective_arity(raw) {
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
        for index in 0..effective_arity(raw) {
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
fn summary_frame(raw: &Raw) -> crate::extractors::metadata::domsinks::taint::FnFrame {
    use crate::extractors::metadata::domsinks::taint::{ArgumentsKind, FnFrame};
    let shadowed = raw.params.iter().any(|param| {
        pat_bound_names(param)
            .iter()
            .any(|name| name == "arguments")
    });
    FnFrame {
        bound: raw
            .params
            .iter()
            .flat_map(|param| pat_bound_names(param))
            .collect(),
        arguments: if shadowed {
            ArgumentsKind::Inherited
        } else {
            ArgumentsKind::Plain {
                origins: (0..effective_arity(raw))
                    .map(|index| Some(format!("\0module-parameter-{index}")))
                    .collect(),
                unverified: false,
            }
        },
        event_param: None,
        is_form_handler: false,
        this_is_component: false,
    }
}

fn prepare_visitor(raw: &Raw, helpers: &CallableRegistry) -> Option<TaintVisitor> {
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
    Some(visitor)
}

#[allow(clippy::option_option)] // outer None = no return seen yet
fn analyze_body(
    raw: &Raw,
    helpers: &CallableRegistry,
) -> Option<(TaintVisitor, Option<Taint>, Option<Option<ElemKind>>)> {
    let mut visitor = prepare_visitor(raw, helpers)?;
    visitor.fn_frames.push(summary_frame(raw));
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
        // Control transfer inside a loop/switch arm (PR3 #75): the
        // arm merge already models may-execution, so `break` /
        // `continue` must not make the whole summary unavailable.
        Stmt::Break(_) | Stmt::Continue(_) => {}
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
