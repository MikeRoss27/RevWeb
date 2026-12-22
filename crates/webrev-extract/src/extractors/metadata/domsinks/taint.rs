// crates/webrev-extract/src/extractors/metadata/domsinks/taint.rs
//! Intra-procedural taint tracker state and flow rules; the AST traversal
//! lives in [`visit`], expression/call classification in [`classify`] and
//! [`call`], sink handling in [`sink`], handler seeding in [`handlers`],
//! scope/callable state in [`state`], DOM-element bindings in
//! [`element`] and origin-guard helpers in [`origin`].

pub(super) mod arguments;
mod call;
mod classify;
mod component;
mod element;
mod handlers;
mod heap;
mod origin;
mod sink;
mod state;
pub(super) mod unverified;
mod visit;

use element::is_nullish;
pub(super) use element::ElemKind;

use super::ast::member_prop_name;
use super::sources::{tier_of_origin, Tier};
use std::collections::{BTreeMap, BTreeSet};
use swc_core::ecma::ast::{BinaryOp, CallExpr, Callee, Expr, Lit, MemberExpr, OptChainBase};
use webrev_core::Confidence;

/// A value found to carry taint.
///
/// `direct` is true only when the value *is* a source expression (not
/// laundered through a variable or a concatenation); together with `tier`
/// (attacker controllability of the source) it drives `High` vs `Medium`
/// confidence. `html_safe` marks a value that passed through a contextual
/// HTML encoder (`encodeURIComponent`, `_.escape`, ...): safe to interpolate
/// into HTML, but *not* safe as code (`eval`, event handler) or as a
/// navigation target (`href`, `location`), where the same characters that
/// were encoded for HTML do not neutralise a `javascript:` scheme or a
/// script body. Full HTML sanitizers (`DOMPurify.sanitize` and friends)
/// clear taint entirely instead of setting this flag.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent taint flags, by design
pub(super) struct Taint {
    pub(super) origin: String,
    pub(super) direct: bool,
    pub(super) tier: Tier,
    pub(super) html_safe: bool,
    /// The encoding also neutralises quotes, so the value is safe
    /// interpolated inside a quoted HTML attribute
    /// (`placeholder="${v}"`). Encoding/stripping only `<`/`>` is
    /// `html_safe` for element content but not `attr_safe`: a quote
    /// in the value breaks out of the attribute.
    pub(super) attr_safe: bool,
    /// The value's scheme/path prefix is fixed by a literal
    /// (`'/redirect?to=' + tainted`, `` `/u/${tainted}` ``), so it cannot
    /// become a `javascript:`/`data:` navigation even though the tail is
    /// attacker-controlled. Only suppresses navigation sinks.
    pub(super) nav_safe: bool,
    /// The value crossed a call whose target resolved to several
    /// possible callees (TECH-4 dispatch union): the flow is real for
    /// at least one target, not necessarily the taken one, so the
    /// confidence score is degraded (TECH-11).
    pub(super) ambiguous: bool,
}

impl Taint {
    /// Taint from a stored/imported origin label (never `direct`).
    pub(super) fn from_origin(origin: String) -> Self {
        let tier = tier_of_origin(&origin);
        Self {
            origin,
            direct: false,
            tier,
            html_safe: false,
            attr_safe: false,
            nav_safe: false,
            ambiguous: false,
        }
    }

    fn direct(origin: String, tier: Tier) -> Self {
        Self {
            origin,
            direct: true,
            tier,
            html_safe: false,
            attr_safe: false,
            nav_safe: false,
            ambiguous: false,
        }
    }

    /// The same taint after passing through a variable/concatenation/etc.
    fn laundered(mut self) -> Self {
        self.direct = false;
        self
    }

    /// The same taint after a named transformation (`origin -> slice`).
    fn transformed(mut self, step: &str) -> Self {
        self.origin = format!("{} -> {step}", self.origin);
        self.direct = false;
        // A transformation (slice, replace, decode, ...) can strip or
        // alter a literal navigation prefix.
        self.nav_safe = false;
        self
    }

    /// Union of two values that may each be the result (`a || b`, ternary
    /// branches, `x += y`): tainted if either is, HTML-safe only if every
    /// tainted contributor is, tier of the most controllable contributor.
    #[allow(clippy::needless_pass_by_value)] // used as `Iterator::reduce` combiner
    fn union(self, other: Self) -> Self {
        Self {
            // The label names the most controllable contributor, so
            // an unverified-caller value merged with a verified
            // source is reported as the verified flow (PR3 #76:
            // the tiers are never pooled under the weaker label).
            origin: if other.tier > self.tier {
                other.origin.clone()
            } else {
                self.origin
            },
            direct: false,
            tier: self.tier.max(other.tier),
            html_safe: self.html_safe && other.html_safe,
            attr_safe: self.attr_safe && other.attr_safe,
            nav_safe: self.nav_safe && other.nav_safe,
            ambiguous: self.ambiguous || other.ambiguous,
        }
    }

    fn union_opt(a: Option<Self>, b: Option<Self>) -> Option<Self> {
        match (a, b) {
            (Some(a), Some(b)) => Some(a.union(b)),
            (a, b) => a.or(b),
        }
    }
}

/// The context a sink interprets its value in; decides whether an
/// `html_safe` (contextually encoded) value is actually safe there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SinkContext {
    Html,
    Code,
    Navigation,
}

/// The literal string an expression starts with, if it is a string literal
/// or a concatenation of literals.
fn literal_prefix(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Lit(Lit::Str(s)) => Some(s.value.to_string_lossy().into_owned()),
        Expr::Paren(p) => literal_prefix(&p.expr),
        Expr::Bin(bin) if bin.op == BinaryOp::Add => {
            let left = literal_prefix(&bin.left)?;
            match literal_prefix(&bin.right) {
                Some(right) => Some(format!("{left}{right}")),
                None => Some(left),
            }
        }
        Expr::Tpl(tpl) if tpl.exprs.is_empty() => Some(
            tpl.quasis
                .iter()
                .filter_map(|quasi| quasi.cooked.as_ref())
                .map(|cooked| cooked.to_string_lossy().into_owned())
                .collect(),
        ),
        _ => None,
    }
}

/// Does this literal prefix fix the URL scheme/path so an appended tainted
/// tail cannot turn the value into a `javascript:`/`data:` navigation?
/// True for path/fragment/query-relative prefixes (`/`, `./`, `../`, `#`,
/// `?`) and for prefixes that already contain a complete scheme
/// (`https://host/`, `mailto:`). A partial scheme (`java` + tainted) or a
/// bare word does not qualify.
fn nav_prefix_is_fixed(prefix: &str) -> bool {
    if prefix.starts_with(['/', '#', '?']) || prefix.starts_with("./") || prefix.starts_with("../")
    {
        return true;
    }
    // Complete scheme: `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":"`
    // before any `/`, `?` or `#`.
    let mut chars = prefix.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() => {}
        _ => return false,
    }
    for ch in chars {
        if ch == ':' {
            return true;
        }
        if !(ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.')) {
            return false;
        }
    }
    false
}

/// Assignment targets that navigate: any `.href` (anchor/area/link),
/// `.formAction`, a form's `.action`, and a frame/script-like element's
/// `.src`. Receiver-name heuristics keep data-model properties
/// (`model.action`, `img.src`) out: those are not navigation.
fn is_navigation_assignment(m: &MemberExpr, lower_prop: &str) -> bool {
    let receiver = super::ast::member_path(&m.obj)
        .unwrap_or_default()
        .to_ascii_lowercase();
    match lower_prop {
        "href" | "formaction" => true,
        "action" => receiver.contains("form"),
        "src" => ["iframe", "frame", "script", "embed", "object"]
            .iter()
            .any(|kind| receiver.contains(kind)),
        _ => false,
    }
}

/// Does this receiver look like a jQuery object (`$(...)`, `jQuery(...)`,
/// a chain rooted in one, or a `$`-prefixed variable)? DOM
/// `append`/`before`/... with a string insert a *text* node and are safe;
/// the jQuery methods of the same name parse HTML.
fn receiver_is_jquery(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => receiver_is_jquery(&p.expr),
        Expr::Ident(id) => id.sym.starts_with('$'),
        Expr::Call(call) => match &call.callee {
            Callee::Expr(callee) => match &**callee {
                Expr::Ident(id) => matches!(id.sym.as_ref(), "$" | "jQuery"),
                Expr::Member(m) => receiver_is_jquery(&m.obj),
                _ => false,
            },
            Callee::Import(_) | Callee::Super(_) => false,
        },
        Expr::Member(m) => receiver_is_jquery(&m.obj),
        _ => false,
    }
}

/// Origin label for every form-value source (PR3 #72). The tier is
/// `Conditional` (see `sources::tier_of_origin`), so a traced flow is
/// `Medium` even when the sink argument is the source expression itself.
const FORM_VALUE_ORIGIN: &str = "form.value";

/// Origin label for JSX-gated component props (PR3 #74). The tier is
/// `Conditional` (see `sources::tier_of_origin`): the caller may or
/// may not feed the prop from a real source, so a traced flow is a
/// `Medium` candidate, never a verified flow.
const COMPONENT_PROP_ORIGIN: &str = "component.prop";

/// Origin label for the unverified-caller tier (PR3 #76): the
/// parameter of a top-level/exported function never called in its
/// own file. The tier is `Unverified` (see
/// `sources::tier_of_origin`), so a traced flow is `Low`, and the
/// exact label is what benchmark harnesses split on to keep this
/// tier out of verified-flow metrics.
const UNVERIFIED_CALLER_ORIGIN: &str = "function parameter (unverified caller)";

/// Events whose handler parameter's `target` is the form/control the
/// user just edited, so `event.target.value` is a form value.
const FORM_EVENTS: &[&str] = &["submit", "input", "change"];

/// Does an event-name string name a form event? jQuery allows several
/// space-separated and namespaced names (`'submit.app input'`).
fn is_form_event_name(name: &str) -> bool {
    name.split_whitespace()
        .any(|token| FORM_EVENTS.contains(&token.split('.').next().unwrap_or(token)))
}

/// Positional arguments with array-literal spreads spliced in
/// (PR3 #75): `show(...[a, b])` passes `a`/`b` at positions 0/1,
/// so summary sink/return resolution sees them. A non-literal
/// spread stays a spread argument and summary resolution declines,
/// as before.
pub(super) fn expanded_args(
    args: &[swc_core::ecma::ast::ExprOrSpread],
) -> std::borrow::Cow<'_, [swc_core::ecma::ast::ExprOrSpread]> {
    if !args
        .iter()
        .any(|arg| arg.spread.is_some() && matches!(&*arg.expr, Expr::Array(_)))
    {
        return std::borrow::Cow::Borrowed(args);
    }
    let mut out = Vec::with_capacity(args.len());
    for arg in args {
        if arg.spread.is_some() {
            if let Expr::Array(array) = &*arg.expr {
                if array
                    .elems
                    .iter()
                    .all(|elem| elem.as_ref().is_some_and(|elem| elem.spread.is_none()))
                {
                    out.extend(array.elems.iter().flatten().cloned());
                    continue;
                }
            }
        }
        out.push(arg.clone());
    }
    std::borrow::Cow::Owned(out)
}

/// String literal argument at `index`, if present and not spread.
fn string_arg(call: &CallExpr, index: usize) -> Option<String> {
    let arg = call.args.get(index).filter(|arg| arg.spread.is_none())?;
    match &*arg.expr {
        Expr::Lit(Lit::Str(s)) => Some(s.value.to_string_lossy().into_owned()),
        _ => None,
    }
}

/// Does this identifier name look like a form element binding (`form`,
/// `loginForm`, `my_form`, `formEl`)? A camel/snake boundary is required
/// so unrelated names that merely end in the letters (`platform`) or
/// contain them (`format`) do not qualify.
fn is_form_like_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("form")
        || name.ends_with("Form")
        || name.ends_with("_form")
        || (name.starts_with("form")
            && name[4..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_uppercase() || c == '_'))
}

/// Does this identifier name look like a `FormData` binding (`formData`,
/// `loginFormData`, `form_data`)? Same boundary discipline as
/// [`is_form_like_name`]: a bare `data` never qualifies.
fn is_formdata_like_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("formdata")
        || name.ends_with("FormData")
        || name.ends_with("_form_data")
        || (name.starts_with("formData")
            && name[8..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_uppercase() || c == '_'))
}

/// One segment of a flattened member chain: a named property or a
/// computed access (`forms[0]`, `elements[name]`).
#[derive(PartialEq, Eq)]
enum ChainSegment {
    Prop(String),
    Computed,
}

/// Flatten `a.b[c].d` into its root expression and segments, or `None`
/// when the chain is rooted in a call/exotic expression.
fn member_chain(expr: &Expr) -> Option<(&Expr, Vec<ChainSegment>)> {
    match expr {
        Expr::Paren(p) => member_chain(&p.expr),
        Expr::Member(m) => {
            let (root, mut segments) = member_chain(&m.obj)?;
            segments.push(match member_prop_name(m) {
                Some(name) => ChainSegment::Prop(name),
                None => ChainSegment::Computed,
            });
            Some((root, segments))
        }
        Expr::OptChain(chain) => match &*chain.base {
            OptChainBase::Member(m) => {
                let (root, mut segments) = member_chain(&m.obj)?;
                segments.push(match member_prop_name(m) {
                    Some(name) => ChainSegment::Prop(name),
                    None => ChainSegment::Computed,
                });
                Some((root, segments))
            }
            OptChainBase::Call(_) => None,
        },
        _ => Some((expr, Vec::new())),
    }
}

/// The two HTML metacharacters that actually enable tag/attribute injection.
/// A hand-rolled entity-encoding `.replace()` chain is only treated as
/// taint-breaking once it covers *both* of these — escaping `&` alone (or
/// quotes alone) still lets `<script>` through, so it must not clear taint.
const REQUIRED_ESCAPED: [char; 2] = ['<', '>'];

/// Intra-procedural taint tracker. Scopes are a stack of
/// `variable name -> taint origin`; `message` handler parameters are seeded as
/// tainted on scope entry.
#[derive(Clone, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent summary flags, by design
pub(super) struct ImportedFunction {
    pub(super) returns: Option<String>,
    /// Parameter → return flows (TECH-4): parameter index, origin
    /// suffix (` -> slice`), and the contextual safety flags the
    /// returned value carries. Substituted with the caller's argument
    /// taint at the call site.
    pub(super) param_returns: Vec<(usize, String, bool, bool, bool)>,
    /// Contextual safety of the source-based return value.
    pub(super) returns_html_safe: bool,
    pub(super) returns_attr_safe: bool,
    /// The callable returns a DOM element/collection (PR3 #73):
    /// `const i = getInput(); i.value` seeds through the binding.
    pub(super) returns_element: Option<ElemKind>,
    pub(super) returns_nav_safe: bool,
    /// Parameter index, transformations, sink label and sink context.
    pub(super) sinks: Vec<(usize, String, String, SinkContext)>,
    pub(super) locations: BTreeSet<String>,
    /// This summary is the union of several possible callees (TECH-4
    /// dispatch): flows through it carry degraded confidence.
    pub(super) ambiguous: bool,
    /// Async callable: its return taint rides the promise and only
    /// materialises on `await` / `.then`, never as the call result.
    pub(super) is_async: bool,
}

impl ImportedFunction {
    /// Union of several possible callees' summaries (dispatch /
    /// same-named methods): every sink and return flow of every
    /// target, marked ambiguous when more than one distinct summary
    /// contributed.
    pub(super) fn union_of(functions: Vec<ImportedFunction>) -> Option<Self> {
        let mut distinct: Vec<ImportedFunction> = Vec::new();
        for function in functions {
            if !distinct.contains(&function) {
                distinct.push(function);
            }
        }
        let mut iter = distinct.into_iter();
        let mut union = iter.next()?;
        let mut count = 1usize;
        for other in iter {
            count += 1;
            if union.returns.is_none() {
                union.returns = other.returns;
                union.returns_html_safe = other.returns_html_safe;
                union.returns_attr_safe = other.returns_attr_safe;
                union.returns_nav_safe = other.returns_nav_safe;
            }
            // May-element union: one arm returning an element is
            // enough for the dispatch result to be a candidate.
            union.returns_element = match (union.returns_element, other.returns_element) {
                (Some(a), Some(b)) => ElemKind::merge(Some(a), Some(b)),
                (a, b) => a.or(b),
            };
            for flow in other.param_returns {
                if !union.param_returns.contains(&flow) {
                    union.param_returns.push(flow);
                }
            }
            for sink in other.sinks {
                if !union.sinks.contains(&sink) {
                    union.sinks.push(sink);
                }
            }
            union.locations.extend(other.locations);
            union.ambiguous = union.ambiguous || other.ambiguous;
        }
        if count > 1 {
            union.ambiguous = true;
        }
        Some(union)
    }
}

/// One enclosing function: its bound parameter names plus, for a
/// form-event handler, its event parameter `(name, is_target)` —
/// `is_target` when destructured as `({target}) => …`, so the binding
/// itself is the control. Lets `event.target.value` resolve lexically
/// without seeding a shadowed inner parameter, and `this.<field>.value`
/// seed only where `this` is the handled form.
/// How `arguments` resolves in one frame (PR3 #75/#76): arrows
/// inherit the enclosing plain function; a plain frame carries the
/// taint origin per parameter index, and whether undeclared
/// positions are caller-supplied (unverified-caller candidate).
#[derive(Clone)]
pub(super) enum ArgumentsKind {
    Inherited,
    Plain {
        origins: Vec<Option<String>>,
        unverified: bool,
    },
}

#[derive(Clone)]
pub(super) struct FnFrame {
    pub(super) bound: Vec<String>,
    pub(super) arguments: ArgumentsKind,
    pub(super) event_param: Option<(String, bool)>,
    pub(super) is_form_handler: bool,
    /// `this` is a component instance here (PR3 #74), so
    /// `this.props.*` seeds. Arrows capture it from the enclosing
    /// frame; a nested plain function resets it.
    pub(super) this_is_component: bool,
}

pub(super) struct TaintVisitor {
    pub(super) imported_functions: BTreeMap<String, ImportedFunction>,
    /// Dispatch unions by owner path (TECH-4): `handlers[type](x)`
    /// resolves to the union of `handlers`' method summaries.
    pub(super) dispatch_functions: BTreeMap<String, ImportedFunction>,
    /// Method summaries by property name (TECH-4): `obj.render(x)`
    /// resolves when `render` is a known object/class method
    /// (union + ambiguous when several distinct ones exist).
    pub(super) method_functions: BTreeMap<String, ImportedFunction>,
    /// Keys owned by the callable registry: defining declarations and
    /// inner shadows must not delete them (shadowing is handled by
    /// scope lookup; redefinition is excluded at registry build).
    pub(super) registry_keys: BTreeSet<String>,
    /// Callable key → body span, so a named `message` handler
    /// registration can seed the right parameter.
    pub(super) registry_spans: BTreeMap<String, (usize, usize)>,
    pub(super) module_calls_only: bool,
    pub(super) linked_trace_locations: BTreeMap<String, BTreeSet<String>>,
    pub(super) scopes: Vec<BTreeMap<String, Option<Taint>>>,
    /// Byte-range spans of function/arrow literals that are `message` handlers,
    /// so their first parameter can be seeded as tainted.
    pub(super) handler_spans: BTreeSet<(usize, usize)>,
    /// Byte-range spans of `submit`/`input`/`change` handler literals,
    /// so `event.target.value` inside them seeds as `form.value` (#72).
    pub(super) form_handler_spans: BTreeSet<(usize, usize)>,
    /// Byte-range spans of JSX-gated component functions/arrows
    /// (PR3 #74), so their first parameter seeds as `component.prop`.
    pub(super) component_spans: BTreeSet<(usize, usize)>,
    /// Byte-range spans of instance methods/constructor/arrow class
    /// properties of component classes (PR3 #74), so `this.props.*`
    /// seeds inside them.
    pub(super) component_class_method_spans: BTreeSet<(usize, usize)>,
    /// Byte-range spans of top-level/exported functions never called
    /// in-file (PR3 #76), so their parameters seed as
    /// `function parameter (unverified caller)` at `Low`.
    pub(super) unverified_spans: BTreeSet<(usize, usize)>,
    /// Enclosing function frames (see [`FnFrame`]).
    pub(super) fn_frames: Vec<FnFrame>,
    /// Function/arrow spans whose first parameter is seeded with a known
    /// taint (iteration/promise callbacks on a tainted receiver).
    pub(super) seeded_params: BTreeMap<(usize, usize), Vec<(usize, Taint)>>,
    /// Function/arrow spans whose parameter at the given index is a
    /// tracked DOM element (PR3 #73): iteration callbacks over an
    /// element collection and IIFEs handed an element argument.
    pub(super) seeded_element_params: BTreeMap<(usize, usize), Vec<(usize, ElemKind)>>,
    /// Whether any heap property state has been recorded (gates the
    /// container-taint scan in `lookup_container`).
    pub(super) heap_used: bool,
    /// Traced `source -> sink` flows as `(value, confidence)`.
    pub(super) traces: Vec<(String, Confidence)>,
    /// Sink context per entry of `traces` (same order), so function
    /// summaries keep the context of the sink inside the summarized body.
    pub(super) trace_contexts: Vec<SinkContext>,
    /// Calibrated confidence score per entry of `traces` (TECH-11).
    pub(super) trace_scores: Vec<u8>,
    /// Current AST traversal depth, bounded in `visit` so a deeply nested
    /// module that slipped past the lexical depth estimate still cannot
    /// overflow the stack through this visitor.
    pub(super) visit_depth: usize,
    /// Byte-range spans of statements/expressions that carried a traced flow,
    /// used to suppress the redundant regex "unverified source" lead.
    pub(super) traced_spans: Vec<(usize, usize)>,
}
