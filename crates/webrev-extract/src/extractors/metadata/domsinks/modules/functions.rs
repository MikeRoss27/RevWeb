use super::{
    exported_locals, locations, BTreeMap, BTreeSet, Decl, ExportValue, Expr, ImportedFunction,
    ModuleDecl, ModuleItem, ParsedModule, Stmt, TaintVisitor,
};
use crate::extractors::metadata::domsinks::ast::pat_bound_names;
use swc_core::ecma::ast::Pat;

mod collect;
mod summary;

use collect::collect_module;
use summary::summary_of;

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
const MAX_SUMMARY_PASSES: usize = 6;
const MAX_OBJECT_PROPS: usize = 64;

/// Summaries plus the derived dispatch/method/spans maps a visitor
/// needs to resolve calls.
#[derive(Clone, Default)]
pub(super) struct CallableRegistry {
    /// Every collected callable key, summarized or not: a call to
    /// a known local callable never falls back to unknown-call
    /// propagation, so a pure mutual-recursion cycle cannot invent
    /// a param-to-return flow with no base case (PR3 #75).
    pub(super) keys: BTreeSet<String>,
    pub(super) functions: BTreeMap<String, ImportedFunction>,
    pub(super) dispatch: BTreeMap<String, ImportedFunction>,
    pub(super) methods: BTreeMap<String, ImportedFunction>,
    pub(super) spans: BTreeMap<String, (usize, usize)>,
}

impl CallableRegistry {
    /// Seed a visitor with this registry, merging method summaries
    /// with any already present (imports) as an ambiguous union.
    pub(super) fn seed(&self, visitor: &mut TaintVisitor) {
        for key in &self.keys {
            visitor.registry_keys.insert(key.clone());
            if let Some(root) = key.split('.').next() {
                visitor.registry_keys.insert(root.to_owned());
            }
        }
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
    /// Highest literal `arguments[i]` position read in the body.
    arguments_arity: usize,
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
    let keys = collected
        .raw
        .iter()
        .map(|raw| raw.key.clone())
        .chain(collected.aliases.iter().map(|(alias, _)| alias.clone()))
        .collect();
    CallableRegistry {
        keys,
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
