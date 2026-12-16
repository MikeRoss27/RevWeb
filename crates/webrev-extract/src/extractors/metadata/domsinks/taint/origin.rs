//! Origin-guard recognition for `message` handlers, regex-pattern
//! helpers for the extraction-safety rule and the `.replace()`
//! strip/encode sanitizer recognition.

use super::super::ast::{member_expr_path, member_prop_name};
use std::collections::BTreeSet;
use swc_core::ecma::ast::{Callee, Expr, ExprOrSpread, Lit};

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
                super::super::sources::global_tail(&path),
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
pub(super) fn is_negated_origin_check(expr: &Expr, param: &str) -> bool {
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
pub(super) fn stmt_exits(stmt: &swc_core::ecma::ast::Stmt) -> bool {
    use swc_core::ecma::ast::Stmt;
    match stmt {
        Stmt::Return(_) | Stmt::Throw(_) => true,
        Stmt::Block(block) => block.stmts.iter().any(stmt_exits),
        _ => false,
    }
}

/// Pattern source of a regex literal or `RegExp('...')` /
/// `new RegExp('...')` with a literal pattern.
pub(super) fn regex_literal_source(expr: &Expr) -> Option<String> {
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
pub(super) fn regex_is_html_safe(source: &str) -> bool {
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

/// HTML metacharacters one `.replace()` / `.replaceAll()` link
/// neutralises, if it recognizably does: entity-encoding a single
/// character (`replace(/</g, '&lt;')`), stripping characters
/// globally (`replace(/[<>&]/g, '')`, `replace(/</g, '')`), or an
/// allowlist strip that removes them (`replace(/[^a-z0-9 ]/g, '')`).
/// Used to recognise links of a sanitizing chain without mistaking
/// an arbitrary, unrelated `.replace()` call for one. A string
/// pattern only counts under `replaceAll`: plain `replace('<', …)`
/// rewrites the first occurrence only and leaves the rest live.
pub(super) fn replace_neutralizes_chars(
    args: &[ExprOrSpread],
    method: &str,
) -> Option<BTreeSet<char>> {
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
