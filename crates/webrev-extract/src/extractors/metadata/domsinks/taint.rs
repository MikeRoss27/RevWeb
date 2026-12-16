// crates/webrev-extract/src/extractors/metadata/domsinks/taint.rs
//! Intra-procedural taint tracker state and flow rules; the AST traversal
//! lives in [`visit`].

mod heap;
mod visit;

use super::ast::{
    fn_or_arrow_span, member_expr_path, member_prop_name, object_is_document, span_tuple,
};
use super::sinks::{
    is_event_handler_attribute, nav_sink, NON_STRING_PLAIN_CALLS, NON_STRING_RESULT_CALLS,
    SIDE_EFFECT_METHOD_CALLS,
};
use super::sources::{
    known_source, tier_of_origin, Tier, DECODER_CALLS, HTML_ENCODER_CALLS, HTML_ENCODER_PATHS,
    SANITIZER_CALLS, SANITIZER_PATHS, TAINT_PRESERVING_CALLS,
};
use std::collections::{BTreeMap, BTreeSet};
use swc_core::common::Spanned;
use swc_core::ecma::ast::{
    AssignExpr, AssignOp, AssignTarget, BinaryOp, CallExpr, Callee, Expr, ExprOrSpread, Lit,
    MemberExpr, NewExpr, OptChainBase, SimpleAssignTarget,
};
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
            origin: self.origin,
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

/// Does this literal text end inside an HTML tag attribute, so an
/// interpolated value lands in attribute context
/// (`` `<input placeholder="${v}">` ``, `` `<a href=${v}>` ``,
/// `` `<div ${v}>` ``)? A value encoded only for element content
/// (`<`/`>` neutralised, quotes live) breaks out there, so its
/// `html_safe` verdict must not suppress the flow.
fn in_html_attribute(literal: &str) -> bool {
    let Some(open) = literal.rfind('<') else {
        return false;
    };
    let tail = &literal[open..];
    if tail.contains('>') {
        return false;
    }
    // Inside a quoted attribute value.
    if tail.matches('"').count() % 2 == 1 || tail.matches('\'').count() % 2 == 1 {
        return true;
    }
    // Unquoted attribute value (`href=${v}`, `href=/x${v}`).
    if let Some(eq) = tail.rfind('=') {
        let after = &tail[eq + 1..];
        if !after.chars().any(char::is_whitespace) {
            return true;
        }
    }
    // Attribute-name position (`<div ${v}>`): spaces/quotes in the
    // value inject new attributes.
    tail.len() > 1
        && tail.ends_with(char::is_whitespace)
        && tail[1..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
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

/// Events whose handler parameter's `target` is the form/control the
/// user just edited, so `event.target.value` is a form value.
const FORM_EVENTS: &[&str] = &["submit", "input", "change"];

/// Does an event-name string name a form event? jQuery allows several
/// space-separated and namespaced names (`'submit.app input'`).
fn is_form_event_name(name: &str) -> bool {
    name.split_whitespace()
        .any(|token| FORM_EVENTS.contains(&token.split('.').next().unwrap_or(token)))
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

/// What a tracked DOM-element binding holds (PR3 #73). The element
/// itself is never taint — an element is not a tainted string — only
/// a `.value` read off a `Control` seeds `form.value`. `Form` and
/// collection bindings have no field value of their own; they matter
/// because field/index reads through them produce a `Control`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ElemKind {
    /// A single element that may be a form control (`querySelector`
    /// result, a form field, `event.target`): `.value` seeds.
    Control,
    /// A form element (`document.forms.myForm`, a form-named
    /// binding): `<field>.value` seeds, bare `.value` does not.
    Form,
    /// `NodeList`/`HTMLCollection` (`querySelectorAll`,
    /// `form.elements`): `[i].value` / `.item(i).value` seeds.
    Collection,
    /// A jQuery object (`$(sel)`): `[0].value` and `.val()` seed.
    JQuery,
}

impl ElemKind {
    fn label(self) -> &'static str {
        match self {
            Self::Control => "element:control",
            Self::Form => "element:form",
            Self::Collection => "element:collection",
            Self::JQuery => "element:jquery",
        }
    }

    fn from_label(label: &str) -> Option<Self> {
        match label {
            "element:control" => Some(Self::Control),
            "element:form" => Some(Self::Form),
            "element:collection" => Some(Self::Collection),
            "element:jquery" => Some(Self::JQuery),
            _ => None,
        }
    }

    /// Kind of a value that may be either of two element kinds
    /// (ternary / logical choice). Mixed collection/control choices
    /// are not tracked: neither `.value` nor `[i].value` is sound
    /// for both arms.
    pub(super) fn merge(a: Option<Self>, b: Option<Self>) -> Option<Self> {
        match (a, b) {
            (Some(x), Some(y)) if x == y => Some(x),
            (Some(Self::Collection), Some(Self::JQuery))
            | (Some(Self::JQuery), Some(Self::Collection)) => Some(Self::Collection),
            (Some(Self::Control), Some(Self::Form)) | (Some(Self::Form), Some(Self::Control)) => {
                Some(Self::Control)
            }
            _ => None,
        }
    }
}

/// Tracked state of one binding as a DOM element (PR3 #73).
#[derive(Clone, Copy, PartialEq, Eq)]
enum ElementState {
    /// Known to hold this element kind.
    Tracked(ElemKind),
    /// Known to hold something else (tombstone written on every
    /// declaration/assignment that is not an element shape), so an
    /// outer element binding cannot leak past a reassignment.
    KnownNot,
    /// No verdict: unbound, a parameter/import, or shadowed by a
    /// binding the tracker did not classify. Name heuristics
    /// (form-named binding, destructured handler target) may apply.
    Untracked,
}

/// `null` / `undefined` / `void …` literal-ish operand, for
/// `querySelector(…) || null`-style element choices.
fn is_nullish(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => is_nullish(&p.expr),
        Expr::Lit(Lit::Null(_)) => true,
        Expr::Ident(id) => id.sym.as_ref() == "undefined",
        Expr::Unary(u) => u.op == swc_core::ecma::ast::UnaryOp::Void,
        _ => false,
    }
}

/// The two HTML metacharacters that actually enable tag/attribute injection.
/// A hand-rolled entity-encoding `.replace()` chain is only treated as
/// taint-breaking once it covers *both* of these — escaping `&` alone (or
/// quotes alone) still lets `<script>` through, so it must not clear taint.
const REQUIRED_ESCAPED: [char; 2] = ['<', '>'];

/// HTML metacharacters one `.replace()` / `.replaceAll()` link
/// neutralises, if it recognizably does: entity-encoding a single
/// character (`replace(/</g, '&lt;')`), stripping characters
/// globally (`replace(/[<>&]/g, '')`, `replace(/</g, '')`), or an
/// allowlist strip that removes them (`replace(/[^a-z0-9 ]/g, '')`).
/// Used to recognise links of a sanitizing chain without mistaking
/// an arbitrary, unrelated `.replace()` call for one. A string
/// pattern only counts under `replaceAll`: plain `replace('<', …)`
/// rewrites the first occurrence only and leaves the rest live.
fn replace_neutralizes_chars(args: &[ExprOrSpread], method: &str) -> Option<BTreeSet<char>> {
    let [pattern, replacement] = args else {
        return None;
    };
    if pattern.spread.is_some() || replacement.spread.is_some() {
        return None;
    }
    let Expr::Lit(Lit::Str(replacement)) = &*replacement.expr else {
        return None;
    };
    let replacement = replacement.value.to_string_lossy();
    // Global regex pattern: single character or character class.
    if let Expr::Lit(Lit::Regex(r)) = &*pattern.expr {
        if !r.flags.as_ref().contains('g') {
            return None;
        }
        let source = r.exp.as_ref();
        if let Some(target) = single_char_regex_source(source) {
            return neutralized_single(target, &replacement);
        }
        let (negated, explicit, ranges) = regex_class(source)?;
        if !replacement.is_empty() {
            return None;
        }
        let in_class =
            |c: char| explicit.contains(&c) || ranges.iter().any(|(lo, hi)| *lo <= c && c <= *hi);
        let neutralized: BTreeSet<char> = "&<>\"'"
            .chars()
            .filter(|c| in_class(*c) != negated)
            .collect();
        return (!neutralized.is_empty()).then_some(neutralized);
    }
    // String pattern: only `replaceAll` rewrites every occurrence.
    if method != "replaceAll" {
        return None;
    }
    let Expr::Lit(Lit::Str(s)) = &*pattern.expr else {
        return None;
    };
    neutralized_single(single_char(&s.value.to_string_lossy())?, &replacement)
}

/// One character neutralised by an entity replacement or by
/// stripping it to the empty string.
fn neutralized_single(target: char, replacement: &str) -> Option<BTreeSet<char>> {
    if !"&<>\"'".contains(target) {
        return None;
    }
    if replacement.is_empty() {
        return Some(BTreeSet::from([target]));
    }
    let entities: &[&str] = match target {
        '&' => &["&amp;"],
        '<' => &["&lt;"],
        '>' => &["&gt;"],
        '"' => &["&quot;"],
        '\'' => &["&#39;", "&apos;"],
        _ => return None,
    };
    entities
        .iter()
        .any(|entity| replacement.eq_ignore_ascii_case(entity))
        .then(|| BTreeSet::from([target]))
}

/// Parse a regex character class (`[<>&]`, `[^a-z0-9\s]`): negated
/// flag, explicit characters and ranges. `\d`/`\w`/`\s` classes are
/// expanded to the ranges they cover for the metacharacter test;
/// hex/unicode escapes bail out (`None`) rather than guess.
type RegexClass = (bool, BTreeSet<char>, Vec<(char, char)>);

fn regex_class(source: &str) -> Option<RegexClass> {
    let inner = source.strip_prefix('[')?.strip_suffix(']')?;
    let (negated, inner) = match inner.strip_prefix('^') {
        Some(rest) => (true, rest),
        None => (false, inner),
    };
    let mut explicit = BTreeSet::new();
    let mut ranges = Vec::new();
    let mut chars = inner.chars().peekable();
    let mut previous: Option<char> = None;
    while let Some(c) = chars.next() {
        let c = if c == '\\' {
            match chars.next()? {
                'd' => {
                    ranges.push(('0', '9'));
                    previous = None;
                    continue;
                }
                'w' => {
                    ranges.extend([('a', 'z'), ('A', 'Z'), ('0', '9')]);
                    explicit.insert('_');
                    previous = None;
                    continue;
                }
                's' => {
                    explicit.extend([' ', '\t', '\n', '\r']);
                    previous = None;
                    continue;
                }
                'x' | 'u' | 'p' | 'P' => return None,
                escaped => escaped,
            }
        } else {
            c
        };
        if c == '-' {
            if let (Some(lo), Some(&next)) = (previous, chars.peek()) {
                if next != ']' {
                    let hi = chars.next()?;
                    let hi = if hi == '\\' { chars.next()? } else { hi };
                    ranges.push((lo, hi));
                    explicit.remove(&lo);
                    previous = None;
                    continue;
                }
            }
            explicit.insert('-');
            previous = Some('-');
            continue;
        }
        explicit.insert(c);
        previous = Some(c);
    }
    Some((negated, explicit, ranges))
}

/// A string that is exactly one character.
fn single_char(value: &str) -> Option<char> {
    let mut chars = value.chars();
    let only = chars.next()?;
    chars.next().is_none().then_some(only)
}

/// A regex source that matches exactly one (optionally backslash-escaped)
/// character, e.g. `&`, `<` or `\<`.
fn single_char_regex_source(source: &str) -> Option<char> {
    match source.chars().collect::<Vec<_>>().as_slice() {
        [c] | ['\\', c] => Some(*c),
        _ => None,
    }
}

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
pub(super) struct FnFrame {
    pub(super) bound: Vec<String>,
    pub(super) event_param: Option<(String, bool)>,
    pub(super) is_form_handler: bool,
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

impl TaintVisitor {
    pub(super) fn new() -> Self {
        Self {
            scopes: vec![BTreeMap::new()],
            imported_functions: BTreeMap::new(),
            dispatch_functions: BTreeMap::new(),
            method_functions: BTreeMap::new(),
            registry_keys: BTreeSet::new(),
            registry_spans: BTreeMap::new(),
            module_calls_only: false,
            linked_trace_locations: BTreeMap::new(),
            handler_spans: BTreeSet::new(),
            form_handler_spans: BTreeSet::new(),
            fn_frames: Vec::new(),
            seeded_params: BTreeMap::new(),
            seeded_element_params: BTreeMap::new(),
            heap_used: false,
            traces: Vec::new(),
            trace_contexts: Vec::new(),
            trace_scores: Vec::new(),
            traced_spans: Vec::new(),
            visit_depth: 0,
        }
    }

    /// Is `name` bound by user code in any enclosing scope (parameter,
    /// declaration, import)? A bound `location`/`document`/`localStorage`/
    /// `eval`/... is not the global, so source/sink recognition of the
    /// global must not fire on it. (A tainted binding is found by `lookup`
    /// before this check matters.)
    pub(super) fn is_bound(&self, name: &str) -> bool {
        self.scopes.iter().any(|scope| scope.contains_key(name))
    }

    /// Is this expression the `document` global (optionally `window.`/
    /// `self.`-prefixed), unshadowed?
    fn is_document_global(&self, expr: &Expr) -> bool {
        match member_chain(expr) {
            Some((Expr::Ident(id), segments)) => {
                let name = id.sym.as_ref();
                if self.is_bound(name) {
                    return false;
                }
                match segments.as_slice() {
                    [] => name == "document",
                    [ChainSegment::Prop(prop)] => {
                        matches!(name, "window" | "self") && prop == "document"
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }

    pub(super) fn lookup(&self, name: &str) -> Option<Taint> {
        self.scopes
            .iter()
            .rev()
            .find_map(|s| s.get(name))
            .cloned()
            .flatten()
            .map(Taint::laundered)
    }

    /// Taint of a binding as a whole: its own taint, or — for a container
    /// — the taint of any recorded property (spread/destructuring/
    /// stringification of the container carries it).
    pub(super) fn lookup_container(&self, name: &str) -> Option<Taint> {
        if let Some(taint) = self.lookup(name) {
            return Some(taint);
        }
        if !self.heap_used {
            return None;
        }
        let prefix = format!("{name}\0");
        self.scopes
            .iter()
            .rev()
            .flat_map(|scope| scope.iter())
            .filter(|(key, _)| key.starts_with(&prefix) && !key.contains('\u{1}'))
            .find_map(|(_, state)| state.clone())
            .map(Taint::laundered)
    }

    pub(super) fn insert_var(&mut self, name: String, origin: String) {
        self.insert_taint(name, Taint::from_origin(origin));
    }

    pub(super) fn insert_taint(&mut self, name: String, taint: Taint) {
        if let Some(top) = self.scopes.last_mut() {
            top.insert(name, Some(taint.laundered()));
        }
    }

    /// `name` is a plain binding or a seeded `namespace.export` path; an inner
    /// binding of the plain name or of the namespace hides it.
    pub(super) fn imported_function(&self, name: &str) -> Option<&ImportedFunction> {
        let root = name.split('.').next().unwrap_or(name);
        if self
            .scopes
            .iter()
            .skip(1)
            .any(|scope| scope.contains_key(root))
        {
            return None;
        }
        self.imported_functions.get(name)
    }

    /// Drop a callable summary on rebinding — unless the registry
    /// owns the key (see `registry_keys`).
    pub(super) fn forget_callable(&mut self, name: &str) {
        if !self.registry_keys.contains(name) {
            self.imported_functions.remove(name);
        }
    }

    /// Resolve a call target to a summary (TECH-4): plain name,
    /// exact member path (`handlers.render`, `ns.export`), computed
    /// dispatch on a known owner (`handlers[type]` → union), or a
    /// known method name on an unknown receiver (`obj.render`).
    /// A shadowed root binding resolves to nothing.
    pub(super) fn resolve_callable(&self, callee: &Expr) -> Option<ImportedFunction> {
        match callee {
            Expr::Paren(paren) => self.resolve_callable(&paren.expr),
            Expr::Ident(id) => self.imported_function(id.sym.as_ref()).cloned(),
            Expr::Member(m) => {
                if let Some(path) = member_expr_path(m) {
                    if let Some(function) = self.imported_function(&path) {
                        return Some(function.clone());
                    }
                }
                // Computed dispatch: `handlers[type](...)`.
                if member_prop_name(m).is_none() {
                    if let Some(owner) = super::ast::member_path(&m.obj) {
                        let root = owner.split('.').next().unwrap_or(&owner);
                        if !self
                            .scopes
                            .iter()
                            .skip(1)
                            .any(|scope| scope.contains_key(root))
                        {
                            if let Some(function) = self.dispatch_functions.get(&owner) {
                                return Some(function.clone());
                            }
                        }
                    }
                    return None;
                }
                // Known method name on an unknown receiver. Built-in
                // sink/string/event method names are never resolved
                // this way: `el.html(x)` stays the jQuery sink and
                // `s.slice(x)` stays a string method even if user
                // code defines same-named methods elsewhere.
                let prop = member_prop_name(m)?;
                if NON_STRING_RESULT_CALLS.contains(&prop.as_str())
                    || SIDE_EFFECT_METHOD_CALLS.contains(&prop.as_str())
                    || matches!(
                        prop.as_str(),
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
                            | "eval"
                            | "then"
                            | "catch"
                            | "finally"
                            | "forEach"
                            | "map"
                            | "filter"
                            | "slice"
                            | "substring"
                            | "substr"
                            | "replace"
                            | "replaceAll"
                            | "split"
                            | "join"
                            | "trim"
                            | "toString"
                            | "valueOf"
                            | "get"
                            | "set"
                            | "has"
                            | "add"
                            | "delete"
                            | "assign"
                            | "open"
                            | "sanitize"
                            | "createHTML"
                    )
                {
                    return None;
                }
                // A receiver that is a plain local object with no
                // such method must not resolve to another object's
                // method: only unknown/computed receivers (call
                // results, `this`, parameters) use the by-name map.
                if let Some(path) = super::ast::member_path(&m.obj) {
                    let root = path.split('.').next().unwrap_or(&path);
                    let root_is_registry_owner = self
                        .registry_keys
                        .iter()
                        .any(|key| key == root || key.starts_with(&format!("{root}.")));
                    if root_is_registry_owner || path == "this" {
                        // `this.render(...)` inside a class/object is
                        // exactly the by-name case.
                        if path != "this" {
                            return None;
                        }
                    }
                }
                // By-name resolution: the receiver's type is unknown,
                // so even a unique summary is degraded.
                self.method_functions
                    .get(&prop)
                    .cloned()
                    .map(|mut function| {
                        function.ambiguous = true;
                        function
                    })
            }
            _ => None,
        }
    }

    /// Return taint of a summarized call: the source-based return
    /// plus each parameter→return flow substituted with the actual
    /// argument taint. No return flow means the callee's result is
    /// clean (e.g. it sanitizes) — that is the summary's verdict.
    pub(super) fn summary_return_taint(
        &self,
        function: &ImportedFunction,
        args: &[ExprOrSpread],
        depth: usize,
    ) -> Option<Taint> {
        let mut result = function.returns.clone().map(|origin| Taint {
            ambiguous: function.ambiguous,
            html_safe: function.returns_html_safe,
            attr_safe: function.returns_attr_safe,
            nav_safe: function.returns_nav_safe,
            ..Taint::from_origin(origin)
        });
        for (index, suffix, html_safe, nav_safe, attr_safe) in &function.param_returns {
            let Some(arg) = args.get(*index).filter(|arg| arg.spread.is_none()) else {
                continue;
            };
            if let Some(taint) = self.classify_depth(&arg.expr, depth + 1) {
                let substituted = Taint {
                    origin: format!("{}{suffix}", taint.origin),
                    direct: false,
                    html_safe: *html_safe || taint.html_safe && suffix.is_empty(),
                    attr_safe: *attr_safe || taint.attr_safe && suffix.is_empty(),
                    nav_safe: *nav_safe,
                    ambiguous: taint.ambiguous || function.ambiguous,
                    ..taint
                };
                result = Taint::union_opt(result, Some(substituted));
            }
        }
        result
    }

    /// Taint of `namespace.export` for a namespace import. The dotted key only
    /// exists at module scope, so any inner binding of the namespace hides it.
    fn namespace_member(&self, path: &str) -> Option<Taint> {
        let (namespace, _) = path.split_once('.')?;
        if self
            .scopes
            .iter()
            .skip(1)
            .any(|scope| scope.contains_key(namespace))
        {
            return None;
        }
        self.scopes
            .first()?
            .get(path)
            .cloned()
            .flatten()
            .map(Taint::laundered)
    }

    pub(super) fn clear_var(&mut self, name: &str) {
        self.forget_callable(name);
        for scope in self.scopes.iter_mut().rev() {
            if let Some(value) = scope.get_mut(name) {
                *value = None;
                return;
            }
        }
    }

    /// Classify an expression's taint, following the three flow rules.
    /// Recursion is depth-bounded: past [`crate::js_parse::MAX_AST_DEPTH`]
    /// the expression is treated as untainted rather than risking the
    /// stack (the lexical estimate in `js_parse` should already have
    /// refused such a file; this is defence in depth).
    pub(super) fn classify(&self, expr: &Expr) -> Option<Taint> {
        self.classify_depth(expr, 0)
    }

    #[allow(clippy::too_many_lines)] // exhaustive expression-form match
    fn classify_depth(&self, expr: &Expr, depth: usize) -> Option<Taint> {
        if depth > crate::js_parse::MAX_AST_DEPTH {
            return None;
        }
        match expr {
            Expr::Paren(p) => self.classify_depth(&p.expr, depth + 1),
            Expr::TsAs(ts) => self.classify_depth(&ts.expr, depth + 1),
            Expr::TsNonNull(ts) => self.classify_depth(&ts.expr, depth + 1),
            Expr::TsTypeAssertion(ts) => self.classify_depth(&ts.expr, depth + 1),
            Expr::TsSatisfies(ts) => self.classify_depth(&ts.expr, depth + 1),
            Expr::TsInstantiation(ts) => self.classify_depth(&ts.expr, depth + 1),
            Expr::TsConstAssertion(ts) => self.classify_depth(&ts.expr, depth + 1),
            Expr::Ident(id) => {
                let name = id.sym.as_ref();
                if let Some(taint) = self.lookup_container(name) {
                    Some(taint)
                } else if !self.is_bound(name) {
                    // Bare globals that are sources themselves: `location`,
                    // `localStorage`, `sessionStorage` (so a later
                    // `.getItem(...)` / property read stays tainted).
                    known_source(name).map(|(label, tier)| Taint::direct(label, tier))
                } else {
                    None
                }
            }
            Expr::Member(m) => self.classify_member(m, depth + 1),
            // `a?.b`, `a?.b?.()`: optional chaining does not cleanse.
            Expr::OptChain(chain) => match &*chain.base {
                OptChainBase::Member(m) => self.classify_member(m, depth + 1),
                OptChainBase::Call(call) => {
                    let call = CallExpr {
                        span: call.span,
                        ctxt: call.ctxt,
                        callee: Callee::Expr(call.callee.clone()),
                        args: call.args.clone(),
                        type_args: call.type_args.clone(),
                    };
                    self.classify_call(&call, depth + 1)
                }
            },
            Expr::Call(call) => self.classify_call(call, depth + 1),
            Expr::New(new_expr) => self.classify_new(new_expr, depth + 1),
            // `+` concatenation and the `||`/`??`/`&&` fallback idioms
            // (`param || "default"`, `param ?? "default"`) all may evaluate
            // to either operand, so a tainted operand on either side taints
            // the whole expression. Every other binary operator produces a
            // number or boolean (`tainted - 1`, `tainted === x`,
            // `tainted instanceof y`, bitwise ops), which cannot carry
            // markup or code into a sink.
            Expr::Bin(bin)
                if matches!(
                    bin.op,
                    BinaryOp::Add
                        | BinaryOp::LogicalOr
                        | BinaryOp::LogicalAnd
                        | BinaryOp::NullishCoalescing
                ) =>
            {
                let left_taint = self.classify_depth(&bin.left, depth + 1);
                let mut right_taint = self.classify_depth(&bin.right, depth + 1);
                // `'<input placeholder="' + v + '">'`: content-only
                // encoding does not survive attribute context.
                if bin.op == BinaryOp::Add
                    && literal_prefix(&bin.left).is_some_and(|prefix| in_html_attribute(&prefix))
                {
                    if let Some(taint) = &mut right_taint {
                        if !taint.attr_safe {
                            taint.html_safe = false;
                        }
                    }
                }
                let merged = Taint::union_opt(left_taint, right_taint);
                match merged {
                    // `'/redirect?to=' + tainted`: literal prefix fixes
                    // the scheme/path, so navigation cannot be hijacked
                    // into `javascript:` (HTML sinks still see the taint).
                    Some(taint)
                        if bin.op == BinaryOp::Add
                            && literal_prefix(&bin.left)
                                .is_some_and(|prefix| nav_prefix_is_fixed(&prefix)) =>
                    {
                        Some(Taint {
                            nav_safe: true,
                            ..taint
                        })
                    }
                    other => other,
                }
            }
            Expr::Tpl(tpl) => tpl
                .exprs
                .iter()
                .enumerate()
                .filter_map(|(index, e)| {
                    let mut taint = self.classify_depth(e, depth + 1)?;
                    // Attribute interpolation downgrades a
                    // content-only encoding (see `in_html_attribute`).
                    let literal_before: String = tpl
                        .quasis
                        .iter()
                        .take(index + 1)
                        .filter_map(|quasi| quasi.cooked.as_ref())
                        .map(|cooked| cooked.to_string_lossy().into_owned())
                        .collect();
                    if in_html_attribute(&literal_before) && !taint.attr_safe {
                        taint.html_safe = false;
                    }
                    Some(taint)
                })
                .reduce(Taint::union)
                .map(|taint| {
                    let prefix = tpl
                        .quasis
                        .first()
                        .and_then(|quasi| quasi.cooked.as_ref())
                        .map(|cooked| cooked.to_string_lossy().into_owned());
                    Taint {
                        nav_safe: prefix.is_some_and(|p| nav_prefix_is_fixed(&p)),
                        ..taint.laundered()
                    }
                }),
            // Tagged template: the tag function receives the substitutions;
            // an unknown tag (`String.raw`, a formatter, ...) plausibly
            // interpolates them, so taint propagates from substitutions.
            Expr::TaggedTpl(tagged) => tagged
                .tpl
                .exprs
                .iter()
                .filter_map(|e| self.classify_depth(e, depth + 1))
                .reduce(Taint::union)
                .map(Taint::laundered),
            // Ternary: either branch may be the value. A constant test
            // prunes the dead branch (same rule as `if` arms).
            Expr::Cond(cond) => match super::ast::constant_condition(&cond.test) {
                Some(true) => self.classify_depth(&cond.cons, depth + 1),
                Some(false) => self.classify_depth(&cond.alt, depth + 1),
                None => Taint::union_opt(
                    self.classify_depth(&cond.cons, depth + 1),
                    self.classify_depth(&cond.alt, depth + 1),
                ),
            }
            .map(Taint::laundered),
            // `await taintedPromise` resolves to the tainted value.
            Expr::Await(awaited) => {
                // `await asyncFn(...)`: the summary's return taint
                // materialises here, not at the call.
                if let Expr::Call(call) = &*awaited.arg {
                    if let Callee::Expr(callee) = &call.callee {
                        if let Some(function) = self.resolve_callable(callee) {
                            if function.is_async {
                                return self
                                    .summary_return_taint(&function, &call.args, depth + 1)
                                    .map(Taint::laundered);
                            }
                        }
                    }
                }
                self.classify_depth(&awaited.arg, depth + 1)
                    .map(Taint::laundered)
            }
            // Sequence expression evaluates to its last operand.
            Expr::Seq(seq) => seq
                .exprs
                .last()
                .and_then(|last| self.classify_depth(last, depth + 1)),
            // Assignment as a value: `el.innerHTML = (x = location.hash)`,
            // `el.innerHTML = (x += location.hash)`. Compound numeric ops
            // (`x -= tainted`) yield a number; `+=`/`||=`/`&&=`/`??=` union
            // the previous value with the right-hand side.
            Expr::Assign(assign) => self.classify_assign_value(assign, depth + 1),
            // Object/array literals carrying tainted members are tainted
            // containers (see the heap model in `visit`): reading a member
            // back out, spreading, or stringifying keeps the taint.
            Expr::Object(object) => object
                .props
                .iter()
                .filter_map(|prop| match prop {
                    swc_core::ecma::ast::PropOrSpread::Spread(spread) => {
                        self.classify_depth(&spread.expr, depth + 1)
                    }
                    swc_core::ecma::ast::PropOrSpread::Prop(prop) => match &**prop {
                        swc_core::ecma::ast::Prop::KeyValue(kv) => {
                            self.classify_depth(&kv.value, depth + 1)
                        }
                        swc_core::ecma::ast::Prop::Shorthand(id) => self.lookup(id.sym.as_ref()),
                        _ => None,
                    },
                })
                .reduce(Taint::union)
                .map(Taint::laundered),
            Expr::Array(array) => array
                .elems
                .iter()
                .flatten()
                .filter_map(|elem| self.classify_depth(&elem.expr, depth + 1))
                .reduce(Taint::union)
                .map(Taint::laundered),
            // Everything else yields a value that cannot carry the tainted
            // text itself: literals, `typeof`/`!`/`-`/`void`/`delete`
            // (boolean/number/type-name), comparisons and arithmetic
            // (handled above by omission), update expressions (number),
            // `yield` (value is whatever `next()` sends in, not the yielded
            // operand), function/class expressions (their source text is
            // developer-written), `this`/`super`/meta properties, JSX
            // elements (child expressions are visited separately), and
            // private names. Unknown forms are *not* assumed clean when a
            // sub-expression is tainted unless the form's result type rules
            // it out, as enumerated here.
            Expr::Lit(_)
            | Expr::Unary(_)
            | Expr::Bin(_)
            | Expr::Update(_)
            | Expr::Yield(_)
            | Expr::Fn(_)
            | Expr::Arrow(_)
            | Expr::Class(_)
            | Expr::This(_)
            | Expr::MetaProp(_)
            | Expr::PrivateName(_)
            | Expr::JSXElement(_)
            | Expr::JSXFragment(_)
            | Expr::JSXMember(_)
            | Expr::JSXNamespacedName(_)
            | Expr::SuperProp(_)
            | Expr::JSXEmpty(_)
            | Expr::Invalid(_) => None,
        }
    }

    fn classify_member(&self, m: &MemberExpr, depth: usize) -> Option<Taint> {
        if depth > crate::js_parse::MAX_AST_DEPTH {
            return None;
        }
        if member_prop_name(m).as_deref() == Some("length") {
            return None;
        }
        if let Some(path) = member_expr_path(m) {
            if let Some((label, tier)) = known_source(&path)
                .filter(|_| !self.is_bound(path.split('.').next().unwrap_or_default()))
            {
                return Some(Taint::direct(label, tier));
            }
            if let Some(taint) = self.namespace_member(&path) {
                return Some(taint);
            }
        }
        if let Some(path) = member_expr_path(m) {
            let tail = super::sources::global_tail(&path);
            // Non-source properties of the `location` object itself
            // (`location.origin`, `.protocol`, `.host`, ...) are constrained
            // to the current origin; the object being a source must not
            // taint them by fallback. Same for the storage API methods.
            if tail.starts_with("location.")
                || matches!(
                    tail,
                    "localStorage.setItem"
                        | "localStorage.removeItem"
                        | "localStorage.clear"
                        | "localStorage.key"
                        | "sessionStorage.setItem"
                        | "sessionStorage.removeItem"
                        | "sessionStorage.clear"
                        | "sessionStorage.key"
                )
            {
                return None;
            }
        }
        // Property of a tainted value stays tainted (conservative), except
        // the heap model in `visit` may know this exact property is clean;
        // that refinement lives in `classify` callers via stored property
        // state checked here.
        if let Some(taint) = self.property_taint(m) {
            return taint;
        }
        // Recognizable form-value read (PR3 #72): `….value` on a DOM
        // lookup, a `document.forms` chain, a form-named binding's
        // field, or a form-event handler's `event.target`. The heap
        // verdict above wins first, so a known-clean recorded field
        // on a form-named data object stays clean. A generic
        // `config.value` matches none of the shapes and falls through.
        if member_prop_name(m).as_deref() == Some("value") && self.is_form_value_member(m) {
            return Some(Taint::direct(
                FORM_VALUE_ORIGIN.to_owned(),
                Tier::Conditional,
            ));
        }
        // An element-producing read (`list[0]`, `f.username`,
        // `el.parentElement`) is an element, not a tainted string:
        // it must not inherit the container's taint by fallback.
        // Recorded heap state above still wins for exact properties.
        if self.element_kind_of(&Expr::Member(m.clone())).is_some() {
            return None;
        }
        self.classify_depth(&m.obj, depth + 1).map(Taint::laundered)
    }

    /// Is `name` the event parameter of an enclosing form-event
    /// handler (`is_target` = destructured `({target})`), unshadowed
    /// by any inner function's parameters?
    fn form_event_param(&self, name: &str) -> Option<bool> {
        for (index, frame) in self.fn_frames.iter().enumerate().rev() {
            if let Some((param, is_target)) = &frame.event_param {
                if param == name {
                    let shadowed = self.fn_frames[index + 1..]
                        .iter()
                        .any(|frame| frame.bound.iter().any(|b| b == name));
                    return (!shadowed).then_some(*is_target);
                }
            }
        }
        None
    }

    /// Recognizable form-value member shapes (PR3 #72 direct shapes,
    /// #73 intermediate bindings); `m` is the `.value` access itself.
    /// The read seeds exactly when the object expression is a tracked
    /// or recognizable control element: a DOM lookup
    /// (`document.querySelector(…).value`), a `document.forms` /
    /// form-named field, a form-event handler's `event.target`, or a
    /// variable bound to any of those (`const i =
    /// document.querySelector('input'); i.value`). A generic
    /// `config.value`, a bare form/collection `.value`, and a binding
    /// reassigned or shadowed away from an element match none of
    /// these and fall through.
    fn is_form_value_member(&self, m: &MemberExpr) -> bool {
        self.element_kind_of(&m.obj) == Some(ElemKind::Control)
    }

    /// Value taint of an assignment expression (see `Expr::Assign` above).
    fn classify_assign_value(&self, assign: &AssignExpr, depth: usize) -> Option<Taint> {
        let right = self.classify_depth(&assign.right, depth + 1);
        match assign.op {
            AssignOp::Assign => right,
            AssignOp::AddAssign
            | AssignOp::AndAssign
            | AssignOp::OrAssign
            | AssignOp::NullishAssign => {
                let previous = match &assign.left {
                    AssignTarget::Simple(SimpleAssignTarget::Ident(bi)) => {
                        self.lookup(bi.id.sym.as_ref())
                    }
                    AssignTarget::Simple(SimpleAssignTarget::Member(m)) => {
                        self.classify_member(m, depth + 1)
                    }
                    _ => None,
                };
                Taint::union_opt(previous, right)
            }
            // `-=`, `*=`, `/=`, `%=`, `**=`, shifts and bitwise ops coerce
            // to number/bigint: the result cannot carry markup.
            _ => None,
        }
    }

    /// Is this expression a `new FormData(…)` construction (global
    /// unshadowed, or `window.FormData`)?
    fn is_new_formdata(&self, expr: &Expr) -> bool {
        let Expr::New(new_expr) = expr else {
            return false;
        };
        match &*new_expr.callee {
            Expr::Ident(id) => id.sym.as_ref() == "FormData" && !self.is_bound("FormData"),
            Expr::Member(m) => {
                member_prop_name(m).as_deref() == Some("FormData")
                    && matches!(
                        super::ast::member_path(&m.obj).as_deref(),
                        Some("window" | "self")
                    )
            }
            _ => false,
        }
    }

    /// Is this `.get(…)` receiver recognizably a `FormData`: a fresh
    /// construction, a binding tracked from one, or a FormData-named
    /// binding (parameter/import from elsewhere)?
    fn is_formdata_receiver(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Paren(p) => self.is_formdata_receiver(&p.expr),
            Expr::Ident(id) => match self.formdata_binding_state(id.sym.as_ref()) {
                // A tracked binding verdict wins over the name: a
                // `formData` known to hold a `Map` must not seed.
                Some(holds) => holds,
                None => is_formdata_like_name(id.sym.as_ref()),
            },
            other => self.is_new_formdata(other),
        }
    }

    /// Remember whether `name` currently holds a `FormData` (marker
    /// key in the scope map, like the regex binding; a tombstone
    /// `None` records a known non-FormData value so an outer marker
    /// cannot leak past a reassignment or shadowing parameter).
    pub(super) fn note_formdata_binding(&mut self, name: &str, expr: &Expr) {
        let holds = self.is_new_formdata(expr)
            || matches!(expr, Expr::Ident(id) if self.is_tracked_formdata(id.sym.as_ref()));
        let key = format!("{name}\0\u{1}formdata");
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(
                key,
                holds.then(|| Taint::from_origin("formdata".to_owned())),
            );
        }
    }

    /// Tracked `FormData` state of a binding: `Some(true)` holds one,
    /// `Some(false)` is known to hold something else, `None` is
    /// untracked or shadowed by a parameter (name heuristic applies).
    fn formdata_binding_state(&self, name: &str) -> Option<bool> {
        let key = format!("{name}\0\u{1}formdata");
        for scope in self.scopes.iter().rev() {
            if let Some(state) = scope.get(&key) {
                return Some(state.is_some());
            }
            if scope.contains_key(name) {
                return None;
            }
        }
        None
    }

    fn is_tracked_formdata(&self, name: &str) -> bool {
        self.formdata_binding_state(name) == Some(true)
    }

    /// Remember whether `name` currently holds a DOM element and of
    /// what kind (PR3 #73; marker key in the scope map like the
    /// `FormData` binding, so lexical scoping, closure capture and
    /// shadowing behave exactly like variable taint). Every
    /// declaration/assignment writes a verdict: a tombstone `None`
    /// for a known non-element, so reassignment to a literal, a data
    /// object or an unknown value invalidates an outer element
    /// binding instead of leaking it.
    pub(super) fn note_element_binding(&mut self, name: &str, expr: &Expr) {
        let kind = self.element_kind_of(expr);
        self.note_element_kind(name, kind);
    }

    /// Write an element verdict for `name` in the current scope.
    pub(super) fn note_element_kind(&mut self, name: &str, kind: Option<ElemKind>) {
        let key = format!("{name}\0\u{1}element");
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(
                key,
                kind.map(|kind| Taint::from_origin(kind.label().to_owned())),
            );
        }
    }

    /// Tracked element state of a binding, resolved lexically: the
    /// innermost scope that either carries the marker or binds the
    /// name (parameter, catch binding, import) decides, so a
    /// shadowing parameter hides an outer element and a closure
    /// captures it when nothing shadows.
    fn element_binding_state(&self, name: &str) -> ElementState {
        let key = format!("{name}\0\u{1}element");
        for scope in self.scopes.iter().rev() {
            if let Some(state) = scope.get(&key) {
                return match state {
                    Some(taint) => ElemKind::from_label(&taint.origin)
                        .map_or(ElementState::KnownNot, ElementState::Tracked),
                    None => ElementState::KnownNot,
                };
            }
            if scope.contains_key(name) {
                return ElementState::Untracked;
            }
        }
        ElementState::Untracked
    }

    /// Element kind of an expression, if it recognizably produces a
    /// DOM element / form / element collection (PR3 #73). This is
    /// the single shape catalogue behind both #72's direct
    /// `….value` seeding and #73's intermediate bindings, so the two
    /// cannot drift apart. Deliberately excluded:
    /// `document.createElement(…)` (its value is code-set, not user
    /// input), generic member reads on unknown objects
    /// (`config.input`), and element properties that are not
    /// controls (`el.innerHTML`, `form.action`).
    pub(super) fn element_kind_of(&self, expr: &Expr) -> Option<ElemKind> {
        self.element_kind_depth(expr, 0)
    }

    fn element_kind_depth(&self, expr: &Expr, depth: usize) -> Option<ElemKind> {
        if depth > 32 {
            return None;
        }
        match expr {
            Expr::Paren(p) => self.element_kind_depth(&p.expr, depth + 1),
            Expr::TsAs(ts) => self.element_kind_depth(&ts.expr, depth + 1),
            Expr::TsNonNull(ts) => self.element_kind_depth(&ts.expr, depth + 1),
            Expr::TsTypeAssertion(ts) => self.element_kind_depth(&ts.expr, depth + 1),
            Expr::TsSatisfies(ts) => self.element_kind_depth(&ts.expr, depth + 1),
            Expr::TsInstantiation(ts) => self.element_kind_depth(&ts.expr, depth + 1),
            Expr::TsConstAssertion(ts) => self.element_kind_depth(&ts.expr, depth + 1),
            Expr::Await(awaited) => {
                // `await getInput()` where the async summary returns
                // an element: the kind materialises on await, like
                // async return taint.
                if let Expr::Call(call) = &*awaited.arg {
                    if let Callee::Expr(callee) = &call.callee {
                        if let Some(function) = self.resolve_callable(callee) {
                            if function.is_async {
                                return function.returns_element;
                            }
                        }
                    }
                }
                self.element_kind_depth(&awaited.arg, depth + 1)
            }
            Expr::Ident(id) => {
                let name = id.sym.as_ref();
                match self.element_binding_state(name) {
                    ElementState::Tracked(kind) => Some(kind),
                    ElementState::KnownNot => None,
                    // Untracked binding: the #72 name heuristics —
                    // a destructured form-handler `({target})` is the
                    // control, a form-named binding is the form.
                    ElementState::Untracked => {
                        if self.form_event_param(name) == Some(true) {
                            Some(ElemKind::Control)
                        } else if is_form_like_name(name) {
                            Some(ElemKind::Form)
                        } else {
                            None
                        }
                    }
                }
            }
            Expr::Member(_) | Expr::OptChain(_) => self.member_element_kind(expr, depth),
            Expr::Call(call) => self.call_element_kind(call, depth),
            // Array of elements / spread of a collection:
            // `[el1, el2]`, `[...document.querySelectorAll('input')]`
            // behave as a collection. A mixed array with data
            // objects is not tracked.
            Expr::Array(array) => {
                if array.elems.is_empty() {
                    return None;
                }
                for elem in array.elems.iter().flatten() {
                    let kind = self.element_kind_depth(&elem.expr, depth + 1)?;
                    let ok = if elem.spread.is_some() {
                        matches!(
                            kind,
                            ElemKind::Collection | ElemKind::JQuery | ElemKind::Form
                        )
                    } else {
                        matches!(kind, ElemKind::Control | ElemKind::Form)
                    };
                    if !ok {
                        return None;
                    }
                }
                Some(ElemKind::Collection)
            }
            Expr::Cond(cond) => ElemKind::merge(
                self.element_kind_depth(&cond.cons, depth + 1),
                self.element_kind_depth(&cond.alt, depth + 1),
            ),
            Expr::Bin(bin)
                if matches!(
                    bin.op,
                    BinaryOp::LogicalOr | BinaryOp::LogicalAnd | BinaryOp::NullishCoalescing
                ) =>
            {
                let left = self.element_kind_depth(&bin.left, depth + 1);
                let right = self.element_kind_depth(&bin.right, depth + 1);
                match (left, right) {
                    (Some(kind), None) if is_nullish(&bin.right) => Some(kind),
                    (None, Some(kind)) if is_nullish(&bin.left) => Some(kind),
                    _ => ElemKind::merge(left, right),
                }
            }
            Expr::Seq(seq) => seq
                .exprs
                .last()
                .and_then(|last| self.element_kind_depth(last, depth + 1)),
            Expr::Assign(assign) if assign.op == AssignOp::Assign => {
                self.element_kind_depth(&assign.right, depth + 1)
            }
            _ => None,
        }
    }

    /// Element kind of a member chain (`list[0]`, `f.username`,
    /// `document.forms.myForm`, `el.parentElement`): resolve the
    /// root's kind, then fold each segment through
    /// [`Self::element_segment_kind`].
    fn member_element_kind(&self, expr: &Expr, depth: usize) -> Option<ElemKind> {
        let (root, segments) = member_chain(expr)?;
        let (mut kind, rest): (ElemKind, &[ChainSegment]) = match root {
            Expr::Ident(id) => {
                let name = id.sym.as_ref();
                if self.is_document_global(root) {
                    // `document.activeElement` is the focused
                    // control; `document.forms…` folds from a
                    // pseudo-collection of forms whose named/indexed
                    // access is the form itself.
                    if segments == [ChainSegment::Prop("activeElement".to_owned())] {
                        return Some(ElemKind::Control);
                    }
                    if segments.first() == Some(&ChainSegment::Prop("forms".to_owned()))
                        && segments.len() >= 2
                    {
                        // Consume the form selector (`forms.myForm`,
                        // `forms[0]`): what remains folds from the
                        // form itself. Bare `document.forms` is a
                        // collection of forms, not of controls, and
                        // is not tracked.
                        (ElemKind::Form, &segments[2..])
                    } else {
                        return None;
                    }
                } else if matches!(name, "window" | "self") && !self.is_bound(name) {
                    if segments.first() == Some(&ChainSegment::Prop("document".to_owned())) {
                        if segments[1..] == [ChainSegment::Prop("activeElement".to_owned())] {
                            return Some(ElemKind::Control);
                        }
                        if segments.get(1) == Some(&ChainSegment::Prop("forms".to_owned()))
                            && segments.len() >= 3
                        {
                            (ElemKind::Form, &segments[3..])
                        } else {
                            return None;
                        }
                    } else {
                        return None;
                    }
                } else if self.form_event_param(name) == Some(false) {
                    // `event.target` / `event.currentTarget` in a
                    // submit/input/change handler is the control/form.
                    match segments.first() {
                        Some(ChainSegment::Prop(prop))
                            if prop == "target" || prop == "currentTarget" =>
                        {
                            (ElemKind::Control, &segments[1..])
                        }
                        _ => return None,
                    }
                } else {
                    (self.element_kind_depth(root, depth + 1)?, &segments[..])
                }
            }
            Expr::This(_) => {
                if self
                    .fn_frames
                    .last()
                    .is_some_and(|frame| frame.is_form_handler)
                {
                    // `this` in a form handler is the form (or the
                    // control the listener was attached to).
                    (ElemKind::Form, &segments[..])
                } else if segments.first() == Some(&ChainSegment::Prop("form".to_owned())) {
                    (ElemKind::Form, &segments[1..])
                } else {
                    return None;
                }
            }
            // Chain rooted in a call/expression:
            // `document.querySelector('form').username`,
            // `list.item(0).parentElement`, `$(sel)[0].form`.
            other => (self.element_kind_depth(other, depth + 1)?, &segments[..]),
        };
        for segment in rest {
            kind = Self::element_segment_kind(kind, segment)?;
        }
        Some(kind)
    }

    /// Kind after one member segment on an element of `kind`, or
    /// `None` when the segment is not an element-producing read.
    fn element_segment_kind(kind: ElemKind, segment: &ChainSegment) -> Option<ElemKind> {
        let prop = match segment {
            ChainSegment::Prop(prop) => Some(prop.as_str()),
            ChainSegment::Computed => None,
        };
        // Traversal reads available on any element.
        match prop {
            Some(
                "parentElement"
                | "firstElementChild"
                | "lastElementChild"
                | "nextElementSibling"
                | "previousElementSibling"
                | "offsetParent",
            ) if matches!(kind, ElemKind::Control | ElemKind::Form) => {
                return Some(ElemKind::Control);
            }
            Some("children" | "childNodes")
                if matches!(kind, ElemKind::Control | ElemKind::Form) =>
            {
                return Some(ElemKind::Collection);
            }
            _ => {}
        }
        match kind {
            ElemKind::Control => match prop {
                Some("form") => Some(ElemKind::Form),
                _ => None,
            },
            ElemKind::Form => match prop {
                Some("elements") => Some(ElemKind::Collection),
                // Form's own non-control properties and methods:
                // `form.action.value` is not a field read.
                Some(
                    "action" | "method" | "name" | "id" | "className" | "target" | "enctype"
                    | "encoding" | "acceptCharset" | "autocomplete" | "noValidate" | "rel"
                    | "length" | "submit" | "reset" | "requestSubmit" | "checkValidity"
                    | "reportValidity" | "dataset" | "style" | "classList" | "value",
                ) => None,
                // Named field access (`form.username`) or indexed
                // control access (`form[0]`).
                _ => Some(ElemKind::Control),
            },
            ElemKind::Collection => match prop {
                Some(
                    "length" | "item" | "namedItem" | "forEach" | "entries" | "keys" | "values"
                    | "value",
                ) => None,
                // Indexed (`list[0]`) or named (`els.username`)
                // control access.
                _ => Some(ElemKind::Control),
            },
            // `$(sel)[0]` is the wrapped element; named reads on
            // a jQuery object are not elements.
            ElemKind::JQuery => match prop {
                None => Some(ElemKind::Control),
                Some(_) => None,
            },
        }
    }

    /// Element kind produced by a call: DOM lookups, scoped lookups
    /// on a tracked element, collection `item`/`namedItem`, jQuery
    /// construction/traversal, `Array.from(collection)`.
    fn call_element_kind(&self, call: &CallExpr, depth: usize) -> Option<ElemKind> {
        let Callee::Expr(callee) = &call.callee else {
            return None;
        };
        // Optional-chain callee: `list?.item(0)`, `el?.querySelector(…)`.
        if let Expr::OptChain(chain) = &**callee {
            if let OptChainBase::Member(m) = &*chain.base {
                let member_call = CallExpr {
                    span: call.span,
                    ctxt: call.ctxt,
                    callee: Callee::Expr(Box::new(Expr::Member(m.clone()))),
                    args: call.args.clone(),
                    type_args: call.type_args.clone(),
                };
                return self.call_element_kind(&member_call, depth + 1);
            }
            return None;
        }
        match &**callee {
            Expr::Ident(id) if matches!(id.sym.as_ref(), "$" | "jQuery") => Some(ElemKind::JQuery),
            Expr::Member(m) => {
                let prop = member_prop_name(m)?;
                if self.is_document_global(&m.obj) {
                    if call.args.is_empty() || call.args.iter().any(|a| a.spread.is_some()) {
                        return None;
                    }
                    return match prop.as_str() {
                        "getElementById" | "querySelector" => Some(ElemKind::Control),
                        "querySelectorAll"
                        | "getElementsByName"
                        | "getElementsByClassName"
                        | "getElementsByTagName" => Some(ElemKind::Collection),
                        _ => None,
                    };
                }
                if prop == "from"
                    && super::ast::member_path(&m.obj).as_deref() == Some("Array")
                    && !self.is_bound("Array")
                {
                    let arg = call.args.first().filter(|arg| arg.spread.is_none())?;
                    return match self.element_kind_depth(&arg.expr, depth + 1) {
                        Some(ElemKind::Collection | ElemKind::JQuery | ElemKind::Form) => {
                            Some(ElemKind::Collection)
                        }
                        _ => None,
                    };
                }
                match self.element_kind_depth(&m.obj, depth + 1)? {
                    ElemKind::Control | ElemKind::Form => match prop.as_str() {
                        "querySelector" => Some(ElemKind::Control),
                        "querySelectorAll"
                        | "getElementsByName"
                        | "getElementsByClassName"
                        | "getElementsByTagName" => Some(ElemKind::Collection),
                        _ => None,
                    },
                    ElemKind::Collection => match prop.as_str() {
                        "item" | "namedItem" if call.args.len() == 1 => Some(ElemKind::Control),
                        _ => None,
                    },
                    ElemKind::JQuery => match prop.as_str() {
                        // `.get(i)` unwraps to the element; `.get()`
                        // returns an array of them.
                        "get" if call.args.len() == 1 => Some(ElemKind::Control),
                        "get" if call.args.is_empty() => Some(ElemKind::Collection),
                        "eq" | "first" | "last" | "find" | "closest" | "parent" | "children"
                        | "siblings" | "next" | "prev" | "filter" | "not" | "has" => {
                            Some(ElemKind::JQuery)
                        }
                        _ => None,
                    },
                }
            }
            _ => None,
        }
        .or_else(|| {
            // Summarized helper returning an element:
            // `const i = getInput(); i.value` (#73). An async
            // helper returns a promise; its kind only materialises
            // on `await` / `.then`.
            let function = self.resolve_callable(callee)?;
            (!function.is_async)
                .then_some(function.returns_element)
                .flatten()
        })
    }

    /// Remember that `name` holds a regex literal (stored in the scope
    /// map under a marker key), or forget it on any other assignment.
    pub(super) fn note_regex_binding(&mut self, name: &str, expr: &Expr) {
        let key = format!("{name}\0\u{1}regex");
        let source = regex_literal_source(expr).or_else(|| match expr {
            Expr::Ident(id) if id.sym.as_ref() != name => self.regex_source_of(expr),
            _ => None,
        });
        if let Some(scope) = self.scopes.last_mut() {
            match source {
                Some(source) => {
                    scope.insert(key, Some(Taint::from_origin(source)));
                }
                None => {
                    scope.remove(&key);
                }
            }
        }
    }

    fn regex_source_of(&self, expr: &Expr) -> Option<String> {
        if let Some(source) = regex_literal_source(expr) {
            return Some(source);
        }
        match expr {
            Expr::Paren(p) => self.regex_source_of(&p.expr),
            Expr::Ident(id) => {
                let key = format!("{}\0\u{1}regex", id.sym.as_ref());
                self.scopes
                    .iter()
                    .rev()
                    .find_map(|scope| scope.get(&key))
                    .cloned()
                    .flatten()
                    .map(|taint| taint.origin)
            }
            _ => None,
        }
    }

    #[allow(clippy::too_many_lines)] // exhaustive callee-form match
    pub(super) fn classify_call(&self, call: &CallExpr, depth: usize) -> Option<Taint> {
        let Callee::Expr(callee) = &call.callee else {
            return None;
        };
        // `v?.slice(1)`: the callee itself is an optional chain whose base
        // is the member access being called.
        if let Expr::OptChain(chain) = &**callee {
            if let OptChainBase::Member(m) = &*chain.base {
                let member_call = CallExpr {
                    span: call.span,
                    ctxt: call.ctxt,
                    callee: Callee::Expr(Box::new(Expr::Member(m.clone()))),
                    args: call.args.clone(),
                    type_args: call.type_args.clone(),
                };
                return self.classify_call(&member_call, depth + 1);
            }
            return None;
        }
        // Form-value calls (PR3 #72) before summary resolution, so a
        // same-named user method cannot steal the shape: jQuery
        // `$(sel).val()` getter (a setter argument is a write, not a
        // source) and `FormData.get(name)`/`getAll(name)` on a fresh
        // `new FormData(…)`, a tracked binding, or a FormData-named
        // binding. A generic `data.get(name)` / `widget.val()` does
        // not match.
        if let Expr::Member(m) = &**callee {
            match member_prop_name(m).as_deref() {
                Some("val")
                    if call.args.is_empty()
                        && (receiver_is_jquery(&m.obj)
                            || self.element_kind_of(&m.obj) == Some(ElemKind::JQuery)) =>
                {
                    return Some(Taint::direct(
                        FORM_VALUE_ORIGIN.to_owned(),
                        Tier::Conditional,
                    ));
                }
                Some("get" | "getAll")
                    if call.args.len() == 1
                        && call.args[0].spread.is_none()
                        && self.is_formdata_receiver(&m.obj) =>
                {
                    return Some(Taint::direct(
                        FORM_VALUE_ORIGIN.to_owned(),
                        Tier::Conditional,
                    ));
                }
                _ => {}
            }
        }
        // An element-producing call (`document.querySelector(…)`,
        // `list.item(0)`, `$(sel)`) returns an element, not a
        // tainted string: a tainted selector argument must not make
        // the element itself flow into a sink (PR3 #73).
        if self.call_element_kind(call, depth).is_some() {
            return None;
        }
        // Summarized callable (TECH-4 registry): its return verdict
        // replaces generic unknown-call propagation, so a callee that
        // sanitizes cleans the result and a param→return flow carries
        // the argument. Recognised sanitizer/encoder paths keep
        // priority over a same-named local summary.
        if call.args.iter().all(|arg| arg.spread.is_none()) {
            let sanitizer_path = match &**callee {
                Expr::Member(m) => member_expr_path(m).is_some_and(|path| {
                    SANITIZER_PATHS.contains(&path.as_str())
                        || HTML_ENCODER_PATHS.contains(&path.as_str())
                }),
                Expr::Ident(id) => {
                    SANITIZER_CALLS.contains(&id.sym.as_ref())
                        || HTML_ENCODER_CALLS.contains(&id.sym.as_ref())
                }
                _ => false,
            };
            if !sanitizer_path {
                if let Some(function) = self.resolve_callable(callee) {
                    if function.is_async {
                        return None;
                    }
                    return self.summary_return_taint(&function, &call.args, depth);
                }
            }
        }
        match &**callee {
            // Full HTML sanitizers clear taint entirely (see sources.rs
            // catalogue; a bare home-grown `sanitize()` is not recognised).
            Expr::Member(m)
                if member_expr_path(m)
                    .as_deref()
                    .is_some_and(|path| SANITIZER_PATHS.contains(&path)) =>
            {
                None
            }
            // `createDOMPurify(window).sanitize(...)`.
            Expr::Member(m)
                if member_prop_name(m).as_deref() == Some("sanitize")
                    && matches!(&*m.obj, Expr::Call(inner) if matches!(&inner.callee, Callee::Expr(c) if matches!(&**c, Expr::Ident(id) if id.sym.as_ref() == "createDOMPurify"))) =>
            {
                None
            }
            Expr::Ident(id) if SANITIZER_CALLS.contains(&id.sym.as_ref()) => None,
            // Contextual HTML encoders: safe for HTML sinks only.
            Expr::Member(m)
                if member_expr_path(m)
                    .as_deref()
                    .is_some_and(|path| HTML_ENCODER_PATHS.contains(&path)) =>
            {
                let transformation = member_prop_name(m).unwrap_or_else(|| "encode".into());
                self.first_tainted_arg(&call.args, depth + 1)
                    .map(|taint| Taint {
                        html_safe: true,
                        // he/lodash/Sanitizer encoders escape quotes.
                        attr_safe: true,
                        ..taint.transformed(&transformation)
                    })
            }
            // Trusted Types: `policy.createHTML(tainted)` is the API whose
            // whole purpose is producing a value safe for HTML sinks; the
            // policy itself is not visible statically, so this trusts the
            // policy to actually sanitise (documented assumption).
            // `createScriptURL` likewise guards navigation/script URLs.
            Expr::Member(m)
                if matches!(
                    member_prop_name(m).as_deref(),
                    Some("createHTML" | "createScriptURL")
                ) =>
            {
                let transformation = member_prop_name(m).unwrap_or_else(|| "createHTML".into());
                let is_script_url = transformation == "createScriptURL";
                self.first_tainted_arg(&call.args, depth + 1)
                    .map(|taint| Taint {
                        html_safe: true,
                        attr_safe: false,
                        nav_safe: is_script_url,
                        ..taint.transformed(&transformation)
                    })
            }
            Expr::Ident(id) if HTML_ENCODER_CALLS.contains(&id.sym.as_ref()) => self
                .first_tainted_arg(&call.args, depth + 1)
                .map(|taint| Taint {
                    html_safe: true,
                    // `encodeURI`/`encodeURIComponent` leave `'`
                    // live; home-grown `escapeHtml` conventions vary.
                    attr_safe: matches!(id.sym.as_ref(), "escape" | "btoa"),
                    ..taint.transformed(id.sym.as_ref())
                }),
            // Decoders undo contextual encoding.
            Expr::Ident(id) if DECODER_CALLS.contains(&id.sym.as_ref()) => self
                .first_tainted_arg(&call.args, depth + 1)
                .map(|taint| Taint {
                    html_safe: false,
                    ..taint.transformed(id.sym.as_ref())
                }),
            // `tainted.replace(pattern, entity)`, possibly chained: break taint
            // only once the chain covers both `<` and `>` (see
            // `REQUIRED_ESCAPED`); an unrecognised or incomplete chain falls
            // back to the generic taint-preserving method-call rule below so
            // a lone unrelated `.replace()` call still propagates taint.
            Expr::Member(m)
                if matches!(
                    member_prop_name(m).as_deref(),
                    Some("replace" | "replaceAll")
                ) =>
            {
                let transformation = member_prop_name(m).unwrap_or_else(|| "method".into());
                match replace_neutralizes_chars(&call.args, &transformation) {
                    Some(chars) => {
                        let mut escaped = chars;
                        let base = self.replace_chain_base(&m.obj, &mut escaped, depth + 1)?;
                        if REQUIRED_ESCAPED.iter().all(|c| escaped.contains(c)) {
                            // Entity-encoding `<`/`>` makes the value safe
                            // for HTML interpolation, not for code/navigation.
                            Some(Taint {
                                html_safe: true,
                                // Attribute-safe only when both
                                // quotes are neutralised too.
                                attr_safe: escaped.contains(&'"') && escaped.contains(&'\''),
                                ..base.transformed(&transformation)
                            })
                        } else {
                            Some(base.transformed(&transformation))
                        }
                    }
                    None => self.classify_depth(&m.obj, depth + 1).map(|taint| {
                        // A non-escaping replace can reintroduce markup
                        // into an encoded value via its replacement text.
                        Taint {
                            html_safe: false,
                            attr_safe: false,
                            ..taint.transformed(&transformation)
                        }
                    }),
                }
            }
            // `namespace.exported(...)` for a namespace import.
            Expr::Member(m)
                if member_expr_path(m)
                    .is_some_and(|path| self.imported_function(&path).is_some()) =>
            {
                let function = self.imported_function(&member_expr_path(m)?)?;
                function.returns.clone().map(|origin| Taint {
                    ambiguous: function.ambiguous,
                    ..Taint::from_origin(origin)
                })
            }
            // Container (de)serialisation and copying preserve taint:
            // `JSON.parse(tainted)`, `JSON.stringify(taintedObj)`,
            // `Object.assign({}, tainted)`, `Object.values(tainted)`,
            // `Array.from(tainted)`, `structuredClone(tainted)`,
            // `Promise.resolve(tainted)` (awaited later).
            Expr::Member(m)
                if matches!(
                    member_expr_path(m).as_deref(),
                    Some(
                        "JSON.parse"
                            | "JSON.stringify"
                            | "Object.assign"
                            | "Object.values"
                            | "Object.entries"
                            | "Object.keys"
                            | "Object.freeze"
                            | "Object.seal"
                            | "Object.fromEntries"
                            | "Array.from"
                            | "Array.of"
                            | "Promise.resolve"
                            | "Reflect.get"
                    )
                ) && !self.is_bound(
                    member_expr_path(m)
                        .as_deref()
                        .and_then(|path| path.split('.').next())
                        .unwrap_or_default(),
                ) =>
            {
                let transformation = member_prop_name(m).unwrap_or_else(|| "method".into());
                call.args
                    .iter()
                    .filter(|arg| arg.spread.is_none())
                    .filter_map(|arg| self.classify_depth(&arg.expr, depth + 1))
                    .reduce(Taint::union)
                    .map(|taint| taint.transformed(&transformation))
            }
            Expr::Ident(id)
                if id.sym.as_ref() == "structuredClone" && !self.is_bound("structuredClone") =>
            {
                self.first_tainted_arg(&call.args, depth + 1)
                    .map(|taint| taint.transformed("structuredClone"))
            }
            // Regex extraction with a metacharacter-free literal pattern
            // (`/f(oo*)/.exec(tainted)`, `tainted.match(/^[a-z0-9-]+$/)`)
            // can only return matched characters, so the result is
            // HTML-safe. A pattern that can match markup (`.`, `<`, a
            // negated class, ...) falls through to generic propagation.
            Expr::Member(m)
                if matches!(
                    member_prop_name(m).as_deref(),
                    Some("exec" | "match" | "matchAll")
                ) =>
            {
                let prop = member_prop_name(m).unwrap_or_default();
                let regex_expr: Option<&Expr> = if prop == "exec" {
                    Some(&m.obj)
                } else {
                    call.args
                        .first()
                        .filter(|arg| arg.spread.is_none())
                        .map(|arg| &*arg.expr)
                };
                let safe_pattern = regex_expr
                    .and_then(|expr| self.regex_source_of(expr))
                    .is_some_and(|source| regex_is_html_safe(&source));
                let receiver = self.classify_depth(&m.obj, depth + 1);
                let argument = call
                    .args
                    .iter()
                    .filter(|arg| arg.spread.is_none())
                    .filter_map(|arg| self.classify_depth(&arg.expr, depth + 1))
                    .reduce(Taint::union);
                Taint::union_opt(receiver, argument).map(|taint| Taint {
                    html_safe: safe_pattern || taint.html_safe,
                    attr_safe: safe_pattern || taint.attr_safe,
                    ..taint.transformed(&prop)
                })
            }
            // `tainted.method(...)` and `obj.method(tainted)`: an unknown
            // method's result may carry either the receiver's or an
            // argument's taint (string methods, formatters, helpers).
            // Known numeric/boolean-result and side-effect-only methods
            // are excluded.
            Expr::Member(m) => {
                let transformation = member_prop_name(m).unwrap_or_else(|| "method".into());
                if NON_STRING_RESULT_CALLS.contains(&transformation.as_str())
                    || SIDE_EFFECT_METHOD_CALLS.contains(&transformation.as_str())
                {
                    return None;
                }
                let receiver = self.classify_depth(&m.obj, depth + 1);
                let argument = call
                    .args
                    .iter()
                    .filter(|arg| arg.spread.is_none())
                    .filter_map(|arg| self.classify_depth(&arg.expr, depth + 1))
                    .reduce(Taint::union);
                Taint::union_opt(receiver, argument).map(|taint| taint.transformed(&transformation))
            }
            Expr::Ident(id) if self.imported_function(id.sym.as_ref()).is_some() => {
                let function = self.imported_function(id.sym.as_ref())?;
                function.returns.clone().map(|origin| Taint {
                    ambiguous: function.ambiguous,
                    ..Taint::from_origin(origin)
                })
            }
            Expr::Ident(id) if TAINT_PRESERVING_CALLS.contains(&id.sym.as_ref()) => self
                .first_tainted_arg(&call.args, depth + 1)
                .map(|taint| taint.transformed(id.sym.as_ref())),
            // Unknown plain call `wrap(tainted)`: the result may carry the
            // argument (a formatter/helper, or a home-grown `sanitize()`
            // whose name alone proves nothing). Numeric/boolean coercions
            // are excluded above via NON_STRING_PLAIN_CALLS. Summarised
            // local/imported functions are handled by their own arms.
            Expr::Ident(id) if !NON_STRING_PLAIN_CALLS.contains(&id.sym.as_ref()) => call
                .args
                .iter()
                .filter(|arg| arg.spread.is_none())
                .filter_map(|arg| self.classify_depth(&arg.expr, depth + 1))
                .reduce(Taint::union)
                .map(|taint| taint.transformed(id.sym.as_ref())),
            _ => None,
        }
    }

    /// `new URL(tainted)` / `new URLSearchParams(tainted)`, and generally
    /// `new Anything(tainted)`: the constructed object carries the
    /// argument's taint, so a later property read, method call, spread or
    /// stringification is still caught. Constructors whose result is a
    /// number/boolean wrapper (`new Number`, `new Boolean`) or a timestamp
    /// (`new Date` from a string yields a date, whose string form is
    /// normalised) do not carry the text and stay clean.
    pub(super) fn classify_new(&self, new_expr: &NewExpr, depth: usize) -> Option<Taint> {
        let name = match &*new_expr.callee {
            Expr::Ident(id) => id.sym.as_ref().to_owned(),
            Expr::Member(m) => member_prop_name(m)?,
            _ => return None,
        };
        if matches!(name.as_str(), "Number" | "Boolean" | "Date" | "BigInt") {
            return None;
        }
        let args = new_expr.args.as_deref()?;
        self.first_tainted_arg(args, depth + 1)
            .map(|taint| taint.transformed(&format!("new {name}")))
    }

    pub(super) fn first_tainted_arg(&self, args: &[ExprOrSpread], depth: usize) -> Option<Taint> {
        if depth > crate::js_parse::MAX_AST_DEPTH {
            return None;
        }
        args.iter()
            .filter(|a| a.spread.is_none())
            .find_map(|a| self.classify_depth(&a.expr, depth + 1))
    }

    /// Walk further down a `.replace()` chain, recording each additional
    /// escaped character into `escaped`, until a non-escaping link or the
    /// tainted base value is reached.
    fn replace_chain_base(
        &self,
        expr: &Expr,
        escaped: &mut BTreeSet<char>,
        depth: usize,
    ) -> Option<Taint> {
        if depth > crate::js_parse::MAX_AST_DEPTH {
            return None;
        }
        if let Expr::Paren(p) = expr {
            return self.replace_chain_base(&p.expr, escaped, depth + 1);
        }
        if let Expr::Call(call) = expr {
            if let Callee::Expr(callee) = &call.callee {
                if let Expr::Member(m) = &**callee {
                    if matches!(
                        member_prop_name(m).as_deref(),
                        Some("replace" | "replaceAll")
                    ) {
                        let method = member_prop_name(m).unwrap_or_default();
                        if let Some(chars) = replace_neutralizes_chars(&call.args, &method) {
                            escaped.extend(chars);
                            return self.replace_chain_base(&m.obj, escaped, depth + 1);
                        }
                    }
                }
            }
        }
        self.classify_depth(expr, depth + 1)
    }

    /// Record a traced `source -> sink` flow in a code context (the
    /// conservative default: an HTML-encoded value is still dangerous).
    pub(super) fn trace(&mut self, taint: Taint, sink: &str, span: swc_core::common::Span) {
        self.trace_ctx(taint, sink, span, SinkContext::Code);
    }

    /// Record a traced flow, suppressing contextually-encoded values only
    /// where the encoding actually neutralises them (HTML sinks).
    /// Confidence: `High` only for a direct, directly-controllable source;
    /// laundered values and conditional sources (storage/cookie/...) are
    /// `Medium`.
    #[allow(clippy::needless_pass_by_value)] // callers hand over the classified value
    pub(super) fn trace_ctx(
        &mut self,
        taint: Taint,
        sink: &str,
        span: swc_core::common::Span,
        context: SinkContext,
    ) {
        if taint.html_safe && context == SinkContext::Html {
            return;
        }
        if taint.nav_safe && context == SinkContext::Navigation {
            return;
        }
        // Calibrated, explainable score (TECH-11); its level
        // preserves the historical rule (direct + directly
        // controllable = High, everything else traced = Medium).
        let factors = webrev_core::ConfidenceFactors {
            source_tier: match taint.tier {
                Tier::Direct => webrev_core::SourceTier::Direct,
                Tier::Conditional => webrev_core::SourceTier::Conditional,
            },
            direct: taint.direct,
            // A contextual encoding that does not neutralise this
            // sink context is a partial sanitizer.
            partial_sanitizer: (taint.html_safe && context != SinkContext::Html)
                || (taint.nav_safe && context != SinkContext::Navigation),
            sink: match context {
                SinkContext::Html => webrev_core::SinkKind::Html,
                SinkContext::Code => webrev_core::SinkKind::Code,
                SinkContext::Navigation => webrev_core::SinkKind::Navigation,
            },
            dynamically_confirmed: false,
            ambiguous_target: taint.ambiguous,
        };
        let score = factors.score();
        self.traces.push((
            format!("DOM XSS: {} -> {sink}", taint.origin),
            factors.level(),
        ));
        self.trace_contexts.push(context);
        self.trace_scores.push(score);
        self.traced_spans.push(span_tuple(span));
    }

    /// Seed the first parameter of a `message` handler (`event.data`) or
    /// of a seeded iteration/promise callback as tainted.
    pub(super) fn seed_handler_param(
        &mut self,
        first_param: Option<String>,
        is_handler: bool,
        span: (usize, usize),
    ) {
        if let Some(name) = first_param {
            if is_handler {
                self.insert_var(name, "event.data".to_owned());
            } else if let Some(taint) = self
                .seeded_params
                .get(&span)
                .and_then(|seeds| seeds.iter().find(|(index, _)| *index == 0))
                .map(|(_, taint)| taint.clone())
            {
                self.insert_taint(name, taint);
            }
        }
    }

    /// Seed every parameter that has a recorded taint (IIFE arguments,
    /// iteration callbacks) by position.
    pub(super) fn seed_params_for(
        &mut self,
        span: (usize, usize),
        params: &[swc_core::ecma::ast::Pat],
    ) {
        if let Some(seeds) = self.seeded_params.get(&span).cloned() {
            for (index, taint) in seeds {
                if let Some(pat) = params.get(index) {
                    for name in super::ast::pat_bound_names(pat) {
                        self.insert_taint(name, taint.clone());
                    }
                }
            }
        }
        // Element parameters (PR3 #73): iteration callbacks over a
        // collection and IIFEs handed an element. The parameter is
        // an element binding, not taint.
        if let Some(seeds) = self.seeded_element_params.get(&span).cloned() {
            for (index, kind) in seeds {
                if let Some(pat) = params.get(index) {
                    self.bind_pattern_element(pat, kind);
                }
            }
        }
    }

    /// Does this handler body start with a strong origin guard with an
    /// early exit (`if (e.origin !== 'https://ok') return;`,
    /// `if (!ALLOWED.includes(e.origin)) return;`)? Only then is
    /// `event.data` treated as coming from a trusted origin and not
    /// seeded. Weak checks (`startsWith`, `includes` on the origin
    /// string, regexes, substring searches) are bypassable
    /// (`https://ok.evil.com` passes `startsWith('https://ok')`) and
    /// never count as a guard; neither does a check without an exit, or
    /// one buried after other statements.
    pub(super) fn origin_guarded(body: &[swc_core::ecma::ast::Stmt], param: Option<&str>) -> bool {
        let Some(param) = param else {
            return false;
        };
        body.iter().take(3).any(|statement| {
            let swc_core::ecma::ast::Stmt::If(if_stmt) = statement else {
                return false;
            };
            is_negated_origin_check(&if_stmt.test, param) && stmt_exits(&if_stmt.cons)
        })
    }

    /// Seed a destructured first parameter of a `message` handler:
    /// `({data}) => ...` binds `data` as `event.data`; other properties
    /// (`origin`, `source`, ...) are not attacker text.
    pub(super) fn seed_handler_pattern(
        &mut self,
        pat: &swc_core::ecma::ast::Pat,
        is_handler: bool,
    ) {
        if !is_handler {
            return;
        }
        if let swc_core::ecma::ast::Pat::Object(object) = pat {
            for prop in &object.props {
                if let swc_core::ecma::ast::ObjectPatProp::Assign(assign) = prop {
                    if assign.key.id.sym.as_ref() == "data" {
                        self.insert_var(assign.key.id.sym.to_string(), "event.data".to_owned());
                    }
                }
                if let swc_core::ecma::ast::ObjectPatProp::KeyValue(kv) = prop {
                    let is_data = match &kv.key {
                        swc_core::ecma::ast::PropName::Ident(id) => id.sym.as_ref() == "data",
                        swc_core::ecma::ast::PropName::Str(s) => {
                            s.value.to_string_lossy() == "data"
                        }
                        _ => false,
                    };
                    if is_data {
                        if let swc_core::ecma::ast::Pat::Ident(bi) = &*kv.value {
                            self.insert_var(bi.id.sym.to_string(), "event.data".to_owned());
                        }
                    }
                }
            }
        }
    }

    /// Handle the sink logic of an assignment. `=` and the appending /
    /// fallback compound ops (`+=`, `||=`, `&&=`, `??=`) can all put a
    /// tainted value into the sink (`el.innerHTML += location.hash`);
    /// numeric compound ops cannot.
    pub(super) fn assign_sink(&mut self, assign: &AssignExpr) {
        if !matches!(
            assign.op,
            AssignOp::Assign
                | AssignOp::AddAssign
                | AssignOp::AndAssign
                | AssignOp::OrAssign
                | AssignOp::NullishAssign
        ) {
            return;
        }
        match &assign.left {
            AssignTarget::Simple(SimpleAssignTarget::Member(m)) => {
                let Some(prop) = member_prop_name(m) else {
                    return;
                };
                let lower = prop.to_ascii_lowercase();
                if lower == "innerhtml" || lower == "outerhtml" || lower == "srcdoc" {
                    if let Some(taint) = self.classify(&assign.right) {
                        let sink = member_expr_path(m).unwrap_or_else(|| format!("(expr).{prop}"));
                        self.trace_ctx(taint, &sink, assign.span(), SinkContext::Html);
                    }
                } else if is_event_handler_attribute(&prop) {
                    if let Some(taint) = self.classify(&assign.right) {
                        self.trace_ctx(
                            taint,
                            &format!("event handler {prop}"),
                            assign.span(),
                            SinkContext::Code,
                        );
                    }
                } else if let Some(sink) = member_expr_path(m).as_deref().and_then(nav_sink) {
                    if let Some(taint) = self.classify(&assign.right) {
                        self.trace_ctx(taint, sink, assign.span(), SinkContext::Navigation);
                    }
                } else if is_navigation_assignment(m, &lower) {
                    // `a.href = tainted` (`javascript:` URL), `form.action`,
                    // `button.formAction`, `iframe.src`: navigation sinks.
                    if let Some(taint) = self.classify(&assign.right) {
                        let sink = member_expr_path(m).unwrap_or_else(|| format!("(expr).{prop}"));
                        self.trace_ctx(taint, &sink, assign.span(), SinkContext::Navigation);
                    }
                }
            }
            AssignTarget::Simple(SimpleAssignTarget::Ident(bi))
                if bi.id.sym.as_ref() == "location" =>
            {
                if let Some(taint) = self.classify(&assign.right) {
                    self.trace_ctx(taint, "location", assign.span(), SinkContext::Navigation);
                }
            }
            _ => {}
        }
    }

    /// Track a simple `x = <tainted>` assignment in the current scope.
    pub(super) fn assign_var(&mut self, assign: &AssignExpr) {
        let AssignTarget::Simple(SimpleAssignTarget::Ident(bi)) = &assign.left else {
            return;
        };
        let name = bi.id.sym.as_ref();
        self.forget_callable(name);
        if name == "location" {
            return;
        }
        let name = name.to_owned();
        match assign.op {
            AssignOp::Assign => {
                // Reassignment invalidates recorded heap properties, then
                // the new value's literal properties are recorded.
                self.clear_props(&name);
                match self.classify(&assign.right) {
                    Some(taint) => self.insert_taint(name.clone(), taint),
                    None => self.clear_var(&name),
                }
                if let Expr::Ident(id) = &*assign.right {
                    self.copy_props(id.sym.as_ref(), &name);
                }
                self.record_literal_props(&name, &assign.right);
                self.note_regex_binding(&name, &assign.right);
                self.note_formdata_binding(&name, &assign.right);
                self.note_element_binding(&name, &assign.right);
            }
            // `x += tainted` / `x ||= tainted` union with the previous
            // value: they must never *erase* existing taint, and they add
            // the right-hand side's taint when present.
            AssignOp::AddAssign
            | AssignOp::AndAssign
            | AssignOp::OrAssign
            | AssignOp::NullishAssign => {
                let merged = Taint::union_opt(self.lookup(&name), self.classify(&assign.right));
                match merged {
                    Some(taint) => self.insert_taint(name.clone(), taint),
                    None => self.clear_var(&name),
                }
                // `el += …` yields a string/number, not the element.
                self.note_element_kind(&name, None);
            }
            // Numeric compound ops (`x -= tainted`, ...) yield a number.
            _ => {
                self.clear_var(&name);
                self.note_element_kind(&name, None);
            }
        }
    }

    /// Body span of a named registry callable referenced as a value
    /// (`addEventListener('message', onMsg)`, `handlers.onMsg`).
    pub(super) fn named_callable_span(&self, expr: &Expr) -> Option<(usize, usize)> {
        let path = super::ast::member_path(expr)?;
        self.registry_spans.get(&path).copied()
    }

    /// Pre-scan a module for named handler registrations
    /// (`addEventListener('message', onMsg)`, `onmessage = h.onMsg`,
    /// and the form events `submit`/`input`/`change`, #72) so the
    /// handler body is seeded even when the declaration is visited
    /// before the registration statement.
    pub(super) fn prescan_message_handlers(&mut self, module: &swc_core::ecma::ast::Module) {
        use swc_core::ecma::visit::{Visit, VisitWith};
        struct Scan<'a> {
            spans: &'a BTreeMap<String, (usize, usize)>,
            found: Vec<(usize, usize)>,
            found_form: Vec<(usize, usize)>,
        }
        impl Scan<'_> {
            fn record(&mut self, handler: &Expr, form: bool) {
                if let Some(path) = super::ast::member_path(handler) {
                    if let Some(span) = self.spans.get(&path) {
                        if form {
                            self.found_form.push(*span);
                        } else {
                            self.found.push(*span);
                        }
                    }
                }
            }
        }
        impl Visit for Scan<'_> {
            fn visit_call_expr(&mut self, call: &CallExpr) {
                let is_listener = match &call.callee {
                    Callee::Expr(callee) => match &**callee {
                        Expr::Member(m) => {
                            member_prop_name(m).as_deref() == Some("addEventListener")
                        }
                        Expr::Ident(id) => id.sym.as_ref() == "addEventListener",
                        _ => false,
                    },
                    _ => false,
                };
                if is_listener {
                    if let Some(event) = string_arg(call, 0) {
                        if let Some(handler) = call.args.get(1) {
                            if event == "message" {
                                self.record(&handler.expr, false);
                            } else if is_form_event_name(&event) {
                                self.record(&handler.expr, true);
                            }
                        }
                    }
                }
                // jQuery form-event registration with a named handler:
                // `$('#f').on('submit', onSubmit)`, `.submit(onSubmit)`.
                if let Callee::Expr(callee) = &call.callee {
                    if let Expr::Member(m) = &**callee {
                        if receiver_is_jquery(&m.obj) {
                            match member_prop_name(m).as_deref() {
                                Some("on" | "bind")
                                    if string_arg(call, 0)
                                        .is_some_and(|event| is_form_event_name(&event)) =>
                                {
                                    if let Some(handler) = call.args.get(1) {
                                        self.record(&handler.expr, true);
                                    }
                                }
                                Some("submit" | "change") => {
                                    if let Some(handler) = call.args.first() {
                                        self.record(&handler.expr, true);
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
                call.visit_children_with(self);
            }
            fn visit_assign_expr(&mut self, assign: &AssignExpr) {
                let is_onmessage = match &assign.left {
                    AssignTarget::Simple(SimpleAssignTarget::Member(m)) => {
                        member_prop_name(m).as_deref() == Some("onmessage")
                    }
                    AssignTarget::Simple(SimpleAssignTarget::Ident(bi)) => {
                        bi.id.sym.as_ref() == "onmessage"
                    }
                    _ => false,
                };
                if is_onmessage {
                    self.record(&assign.right, false);
                }
                let is_on_form_event = match &assign.left {
                    AssignTarget::Simple(SimpleAssignTarget::Member(m)) => matches!(
                        member_prop_name(m).as_deref(),
                        Some("onsubmit" | "oninput" | "onchange")
                    ),
                    _ => false,
                };
                if is_on_form_event {
                    self.record(&assign.right, true);
                }
                assign.visit_children_with(self);
            }
        }
        let mut scan = Scan {
            spans: &self.registry_spans,
            found: Vec::new(),
            found_form: Vec::new(),
        };
        module.visit_with(&mut scan);
        self.handler_spans.extend(scan.found);
        self.form_handler_spans.extend(scan.found_form);
    }

    /// Register a `message` handler assigned via `onmessage = fn`.
    pub(super) fn register_onmessage(&mut self, assign: &AssignExpr) {
        let is_onmessage = match &assign.left {
            AssignTarget::Simple(SimpleAssignTarget::Member(m)) => {
                member_prop_name(m).as_deref() == Some("onmessage")
            }
            AssignTarget::Simple(SimpleAssignTarget::Ident(bi)) => {
                bi.id.sym.as_ref() == "onmessage"
            }
            _ => false,
        };
        if is_onmessage {
            if let Some(span) =
                fn_or_arrow_span(&assign.right).or_else(|| self.named_callable_span(&assign.right))
            {
                self.handler_spans.insert(span);
            }
        }
    }

    /// Register a `message` handler passed to `addEventListener('message', fn)`.
    pub(super) fn register_addeventlistener(&mut self, call: &CallExpr) {
        let Callee::Expr(callee) = &call.callee else {
            return;
        };
        let is_add_event_listener = match &**callee {
            Expr::Member(m) => member_prop_name(m).as_deref() == Some("addEventListener"),
            Expr::Ident(id) => id.sym.as_ref() == "addEventListener",
            _ => false,
        };
        if !is_add_event_listener {
            return;
        }
        let Some(first) = call.args.first() else {
            return;
        };
        if first.spread.is_some() {
            return;
        }
        let Expr::Lit(Lit::Str(s)) = &*first.expr else {
            return;
        };
        if &*s.value.to_string_lossy() != "message" {
            return;
        }
        if let Some(handler) = call.args.get(1) {
            if let Some(span) =
                fn_or_arrow_span(&handler.expr).or_else(|| self.named_callable_span(&handler.expr))
            {
                self.handler_spans.insert(span);
            }
        }
    }

    /// Register a form-event handler assigned via
    /// `onsubmit`/`oninput`/`onchange = fn` (#72).
    pub(super) fn register_on_form_event(&mut self, assign: &AssignExpr) {
        let is_on_form_event = match &assign.left {
            AssignTarget::Simple(SimpleAssignTarget::Member(m)) => matches!(
                member_prop_name(m).as_deref(),
                Some("onsubmit" | "oninput" | "onchange")
            ),
            _ => false,
        };
        if is_on_form_event {
            if let Some(span) =
                fn_or_arrow_span(&assign.right).or_else(|| self.named_callable_span(&assign.right))
            {
                self.form_handler_spans.insert(span);
            }
        }
    }

    /// Register a form-event handler passed to
    /// `addEventListener('submit'|'input'|'change', fn)` or a jQuery
    /// `.on('submit', fn)` / `.submit(fn)` / `.change(fn)` (#72).
    pub(super) fn register_form_handler(&mut self, call: &CallExpr) {
        let Callee::Expr(callee) = &call.callee else {
            return;
        };
        let handler = match &**callee {
            Expr::Member(m) if member_prop_name(m).as_deref() == Some("addEventListener") => {
                string_arg(call, 0)
                    .is_some_and(|event| is_form_event_name(&event))
                    .then(|| call.args.get(1))
                    .flatten()
            }
            Expr::Ident(id) if id.sym.as_ref() == "addEventListener" => string_arg(call, 0)
                .is_some_and(|event| is_form_event_name(&event))
                .then(|| call.args.get(1))
                .flatten(),
            Expr::Member(m) if receiver_is_jquery(&m.obj) => match member_prop_name(m).as_deref() {
                Some("on" | "bind") => string_arg(call, 0)
                    .is_some_and(|event| is_form_event_name(&event))
                    .then(|| call.args.get(1))
                    .flatten(),
                Some("submit" | "change") => call.args.first(),
                _ => None,
            },
            _ => None,
        };
        if let Some(handler) = handler {
            if let Some(span) =
                fn_or_arrow_span(&handler.expr).or_else(|| self.named_callable_span(&handler.expr))
            {
                self.form_handler_spans.insert(span);
            }
        }
    }

    /// Taint of the first positional argument, if any.
    fn first_arg_taint(&self, call: &CallExpr) -> Option<Taint> {
        call.args
            .first()
            .filter(|arg| arg.spread.is_none())
            .and_then(|arg| self.classify(&arg.expr))
    }

    /// Handle the sink logic of a call expression.
    pub(super) fn call_sink(&mut self, call: &CallExpr) {
        if let Callee::Expr(callee) = &call.callee {
            if let Some(function) = self
                .resolve_callable(callee)
                .filter(|_| call.args.iter().all(|arg| arg.spread.is_none()))
            {
                for (index, suffix, sink, context) in function.sinks {
                    let Some(arg) = call.args.get(index).filter(|arg| arg.spread.is_none()) else {
                        continue;
                    };
                    if let Some(taint) = self.classify(&arg.expr) {
                        let origin = format!("{}{suffix}", taint.origin);
                        let flow = format!("DOM XSS: {origin} -> {sink}");
                        self.linked_trace_locations
                            .entry(flow)
                            .or_default()
                            .extend(function.locations.iter().cloned());
                        self.trace_ctx(
                            Taint {
                                origin,
                                direct: false,
                                ambiguous: taint.ambiguous || function.ambiguous,
                                ..taint
                            },
                            &sink,
                            call.span(),
                            context,
                        );
                    }
                }
                return;
            }
        }
        let Callee::Expr(callee) = &call.callee else {
            return;
        };
        match &**callee {
            Expr::Ident(id) if id.sym.as_ref() == "eval" && !self.is_bound("eval") => {
                if let Some(taint) = self.first_tainted_arg(&call.args, 0) {
                    self.trace_ctx(taint, "eval", call.span(), SinkContext::Code);
                }
            }
            // `setTimeout(taintedString, ...)` / `setInterval(...)`: a
            // string first argument is evaluated as code. A function
            // argument classifies clean, so this only fires on strings.
            Expr::Ident(id)
                if matches!(id.sym.as_ref(), "setTimeout" | "setInterval")
                    && !self.is_bound(id.sym.as_ref()) =>
            {
                if let Some(taint) = self.first_arg_taint(call) {
                    let sink = id.sym.to_string();
                    self.trace_ctx(taint, &sink, call.span(), SinkContext::Code);
                }
            }
            // `$(tainted)` / `jQuery(tainted)`: an HTML string argument is
            // parsed into DOM nodes (a selector argument is not, but the
            // two are indistinguishable statically when tainted).
            Expr::Ident(id)
                if matches!(id.sym.as_ref(), "$" | "jQuery") && !self.is_bound(id.sym.as_ref()) =>
            {
                if let Some(taint) = self.first_arg_taint(call) {
                    let sink = format!("{}()", id.sym);
                    self.trace_ctx(taint, &sink, call.span(), SinkContext::Html);
                }
            }
            Expr::Member(m) => self.member_call_sink(call, m),
            _ => {}
        }
    }

    pub(super) fn member_call_sink(&mut self, call: &CallExpr, m: &MemberExpr) {
        let Some(prop) = member_prop_name(m) else {
            return;
        };
        let lower = prop.to_ascii_lowercase();
        let path = member_expr_path(m);
        if lower == "setattribute" {
            let args = call.args.as_slice();
            if let (
                Some(ExprOrSpread {
                    expr: first,
                    spread: None,
                }),
                Some(ExprOrSpread {
                    expr: second,
                    spread: None,
                }),
            ) = (args.first(), args.get(1))
            {
                if let Expr::Lit(Lit::Str(attribute)) = &**first {
                    let attribute = attribute.value.to_string_lossy().into_owned();
                    let context = if is_event_handler_attribute(&attribute) {
                        Some(SinkContext::Code)
                    } else if attribute.eq_ignore_ascii_case("srcdoc") {
                        Some(SinkContext::Html)
                    } else if matches!(
                        attribute.to_ascii_lowercase().as_str(),
                        "href" | "action" | "formaction" | "xlink:href"
                    ) {
                        Some(SinkContext::Navigation)
                    } else {
                        None
                    };
                    if let (Some(context), Some(taint)) = (context, self.classify(second)) {
                        self.trace_ctx(
                            taint,
                            &format!("setAttribute({attribute})"),
                            call.span(),
                            context,
                        );
                    }
                }
            }
        } else if (lower == "write" || lower == "writeln") && object_is_document(m) {
            if let Some(taint) = self.first_tainted_arg(&call.args, 0) {
                self.trace_ctx(
                    taint,
                    &format!("document.{prop}"),
                    call.span(),
                    SinkContext::Html,
                );
            }
        } else if lower == "insertadjacenthtml" {
            // `insertAdjacentHTML(position, html)`: only the second
            // argument is markup; a tainted position string is not a flow.
            if let Some(html) = call.args.get(1).filter(|arg| arg.spread.is_none()) {
                if let Some(taint) = self.classify(&html.expr) {
                    let sink = path.unwrap_or_else(|| "insertAdjacentHTML".to_owned());
                    self.trace_ctx(taint, &sink, call.span(), SinkContext::Html);
                }
            }
        } else if lower == "sethtmlunsafe" || lower == "createcontextualfragment" {
            if let Some(taint) = self.first_arg_taint(call) {
                let sink = path.unwrap_or_else(|| prop.clone());
                self.trace_ctx(taint, &sink, call.span(), SinkContext::Html);
            }
        } else if lower == "html"
            || (matches!(
                lower.as_str(),
                "append" | "prepend" | "before" | "after" | "replacewith"
            ) && receiver_is_jquery(&m.obj))
        {
            // jQuery HTML insertion. `.html()` has no DOM namesake; the
            // others need a jQuery-looking receiver (DOM versions insert
            // text nodes). No argument (getter form) classifies clean.
            if let Some(taint) = self.first_arg_taint(call) {
                let sink = path.unwrap_or_else(|| format!("(expr).{prop}"));
                self.trace_ctx(taint, &sink, call.span(), SinkContext::Html);
            }
        } else if matches!(lower.as_str(), "settimeout" | "setinterval") {
            if let Some(taint) = self.first_arg_taint(call) {
                let sink = path.unwrap_or_else(|| prop.clone());
                self.trace_ctx(taint, &sink, call.span(), SinkContext::Code);
            }
        } else if matches!(lower.as_str(), "assign" | "replace")
            && path.as_deref().is_some_and(|p| {
                matches!(
                    super::sources::global_tail(p),
                    "location.assign" | "location.replace"
                )
            })
        {
            // `location.assign(tainted)` / `location.replace(tainted)`.
            if let Some(taint) = self.first_arg_taint(call) {
                let sink = path.unwrap_or_else(|| format!("location.{prop}"));
                self.trace_ctx(taint, &sink, call.span(), SinkContext::Navigation);
            }
        } else if lower == "open"
            && path
                .as_deref()
                .is_some_and(|p| matches!(p, "window.open" | "self.open"))
        {
            if let Some(taint) = self.first_arg_taint(call) {
                self.trace_ctx(taint, "window.open", call.span(), SinkContext::Navigation);
            }
        }
    }
}

/// Is `expr` exactly `{param}.origin`?
fn is_origin_member(expr: &Expr, param: &str) -> bool {
    match expr {
        Expr::Paren(p) => is_origin_member(&p.expr, param),
        Expr::Member(m) => {
            member_prop_name(m).as_deref() == Some("origin")
                && matches!(&*m.obj, Expr::Ident(id) if id.sym.as_ref() == param)
        }
        _ => false,
    }
}

/// A value an origin can be meaningfully compared against: a string
/// literal, a named constant, or our own `location.origin`.
fn is_origin_comparable(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => is_origin_comparable(&p.expr),
        Expr::Lit(Lit::Str(_)) | Expr::Ident(_) => true,
        Expr::Member(m) => member_expr_path(m).is_some_and(|path| {
            matches!(
                super::sources::global_tail(&path),
                "location.origin" | "window.location.origin"
            )
        }),
        _ => false,
    }
}

/// `ALLOWED.includes(e.origin)` / `ALLOWED.indexOf(e.origin)` whitelist
/// membership (the receiver is the list, the origin is the argument —
/// the reverse, `e.origin.includes('ok')`, is a weak substring check).
fn is_whitelist_membership(expr: &Expr, param: &str) -> Option<&'static str> {
    let Expr::Call(call) = expr else {
        return None;
    };
    let Callee::Expr(callee) = &call.callee else {
        return None;
    };
    let Expr::Member(m) = &**callee else {
        return None;
    };
    let prop = member_prop_name(m)?;
    if !matches!(prop.as_str(), "includes" | "indexOf") {
        return None;
    }
    // Receiver must not be the origin string itself.
    if is_origin_member(&m.obj, param) {
        return None;
    }
    let arg = call.args.first().filter(|arg| arg.spread.is_none())?;
    is_origin_member(&arg.expr, param).then_some(if prop == "includes" {
        "includes"
    } else {
        "indexOf"
    })
}

/// A negated strong origin check, as used in an early-exit guard:
/// `e.origin !== X`, `X !== e.origin`, `!ALLOWED.includes(e.origin)`,
/// `ALLOWED.indexOf(e.origin) === -1` (or `< 0`).
fn is_negated_origin_check(expr: &Expr, param: &str) -> bool {
    match expr {
        Expr::Paren(p) => is_negated_origin_check(&p.expr, param),
        Expr::Unary(unary) if unary.op == swc_core::ecma::ast::UnaryOp::Bang => {
            is_whitelist_membership(&unary.arg, param) == Some("includes")
        }
        Expr::Bin(bin) => {
            use swc_core::ecma::ast::BinaryOp;
            match bin.op {
                BinaryOp::NotEq | BinaryOp::NotEqEq => {
                    (is_origin_member(&bin.left, param) && is_origin_comparable(&bin.right))
                        || (is_origin_member(&bin.right, param) && is_origin_comparable(&bin.left))
                }
                BinaryOp::EqEq | BinaryOp::EqEqEq => {
                    // `ALLOWED.indexOf(e.origin) === -1`
                    is_whitelist_membership(&bin.left, param) == Some("indexOf")
                        && is_negative_one(&bin.right)
                }
                BinaryOp::Lt => {
                    is_whitelist_membership(&bin.left, param) == Some("indexOf")
                        && matches!(&*bin.right, Expr::Lit(Lit::Num(n)) if n.value == 0.0)
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn is_negative_one(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => is_negative_one(&p.expr),
        Expr::Unary(unary) if unary.op == swc_core::ecma::ast::UnaryOp::Minus => {
            matches!(&*unary.arg, Expr::Lit(Lit::Num(n)) if n.value.to_bits() == 1.0_f64.to_bits())
        }
        _ => false,
    }
}

/// Does this statement unconditionally leave the handler (`return` /
/// `throw`, possibly in a block)?
fn stmt_exits(stmt: &swc_core::ecma::ast::Stmt) -> bool {
    use swc_core::ecma::ast::Stmt;
    match stmt {
        Stmt::Return(_) | Stmt::Throw(_) => true,
        Stmt::Block(block) => block.stmts.iter().any(stmt_exits),
        _ => false,
    }
}

/// Pattern source of a regex literal or `RegExp('...')` /
/// `new RegExp('...')` with a literal pattern.
fn regex_literal_source(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Lit(Lit::Regex(regex)) => Some(regex.exp.as_ref().to_owned()),
        Expr::Paren(p) => regex_literal_source(&p.expr),
        Expr::Call(call) => {
            let Callee::Expr(callee) = &call.callee else {
                return None;
            };
            if !matches!(&**callee, Expr::Ident(id) if id.sym.as_ref() == "RegExp") {
                return None;
            }
            match call.args.first().map(|arg| &*arg.expr) {
                Some(Expr::Lit(Lit::Str(s))) => Some(s.value.to_string_lossy().into_owned()),
                _ => None,
            }
        }
        Expr::New(new_expr) => {
            if !matches!(&*new_expr.callee, Expr::Ident(id) if id.sym.as_ref() == "RegExp") {
                return None;
            }
            match new_expr
                .args
                .as_deref()
                .and_then(|args| args.first())
                .map(|arg| &*arg.expr)
            {
                Some(Expr::Lit(Lit::Str(s))) => Some(s.value.to_string_lossy().into_owned()),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Can this regex literal only match text without HTML metacharacters?
/// Conservative: rejects the `.` wildcard, negated classes/escapes
/// (`[^...]`, `\W`, `\D`, `\S`), any literal HTML metacharacter, and
/// character ranges spanning a metacharacter.
fn regex_is_html_safe(source: &str) -> bool {
    const META: &[char] = &['<', '>', '&', '"', '\'', '`', '='];
    let chars: Vec<char> = source.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        match chars[i] {
            '\\' => match chars.get(i + 1) {
                Some('W' | 'D' | 'S') | None => return false,
                Some(_) => i += 2,
            },
            '[' => {
                if chars.get(i + 1) == Some(&'^') {
                    return false;
                }
                i += 1;
                let mut previous: Option<char> = None;
                while i < chars.len() && chars[i] != ']' {
                    if chars[i] == '\\' {
                        match chars.get(i + 1) {
                            Some('W' | 'D' | 'S') | None => return false,
                            Some(&escaped) => {
                                previous = Some(escaped);
                                i += 2;
                                continue;
                            }
                        }
                    }
                    if META.contains(&chars[i]) {
                        return false;
                    }
                    if chars[i] == '-' {
                        if let (Some(lo), Some(&hi)) = (previous, chars.get(i + 1)) {
                            if hi != ']' && META.iter().any(|&meta| lo <= meta && meta <= hi) {
                                return false;
                            }
                        }
                    }
                    previous = Some(chars[i]);
                    i += 1;
                }
                i += 1;
            }
            '.' => return false,
            c if META.contains(&c) => return false,
            _ => i += 1,
        }
    }
    true
}
