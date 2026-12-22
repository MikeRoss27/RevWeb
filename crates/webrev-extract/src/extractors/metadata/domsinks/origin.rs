//! `postMessage` handler origin-check classification (regex fallback).

/// Cap on the handler-body window scanned for an `origin` check.
const ORIGIN_WINDOW: usize = 8192;

/// Strength of a `postMessage` handler's origin check, recognised
/// structurally rather than by the mere presence of the word `origin`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum OriginCheck {
    /// Exact comparison (`e.origin !== 'https://ok'`) or whitelist
    /// membership (`ALLOWED.includes(e.origin)`).
    Strong,
    /// Substring/prefix/regex check on the origin string
    /// (`e.origin.startsWith(...)`, `.includes(...)`, `.match(...)`):
    /// bypassable, e.g. `https://ok.evil.com`.
    Weak,
    /// No origin check found.
    None,
}

/// Extract the handler body starting near `start`: from the first `{`
/// to its matching `}` (quote-aware, capped), or a short window for
/// expression-bodied handlers.
pub(super) fn handler_window(body: &str, start: usize) -> &str {
    let rest = &body[start..];
    let Some(open) = rest.find('{') else {
        let mut end = rest.len().min(512);
        while end > 0 && !rest.is_char_boundary(end) {
            end -= 1;
        }
        return &rest[..end];
    };
    if open > 512 {
        // The first brace is too far away to be this handler's body.
        let mut end = rest.len().min(512);
        while end > 0 && !rest.is_char_boundary(end) {
            end -= 1;
        }
        return &rest[..end];
    }
    let bytes = rest.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut i = open;
    while i < bytes.len().min(open + ORIGIN_WINDOW) {
        let c = bytes[i];
        match quote {
            Some(q) => {
                if c == b'\\' {
                    i += 1;
                } else if c == q {
                    quote = None;
                }
            }
            None => match c {
                b'\'' | b'"' | b'`' => quote = Some(c),
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return &rest[..=i];
                    }
                }
                _ => {}
            },
        }
        i += 1;
    }
    let mut end = rest.len().min(open + ORIGIN_WINDOW);
    while end > 0 && !rest.is_char_boundary(end) {
        end -= 1;
    }
    &rest[..end]
}

/// Classify the origin check inside a handler window. Strong patterns:
/// `.origin` compared with `===`/`!==`/`==`/`!=` (either side), or
/// passed to a whitelist `.includes(...)`/`.indexOf(...)`. Weak
/// patterns: string methods called *on* the origin. Anything else that
/// merely mentions `origin` is not a check.
pub(super) fn classify_origin_check(window: &str) -> OriginCheck {
    let lower = window.to_ascii_lowercase();
    let mut weak = false;
    let mut search_from = 0usize;
    while let Some(found) = lower[search_from..].find(".origin") {
        let at = search_from + found;
        let after = lower[at + ".origin".len()..].trim_start();
        let before = lower[..at].trim_end();
        // Weak: regex test against the origin (`/ok/.test(e.origin)`).
        if before.contains(".test(") {
            if let Some(call_at) = before.rfind(".test(") {
                if !before[call_at..].contains(')') {
                    weak = true;
                }
            }
        }
        // Weak: method call on the origin string itself.
        if after.starts_with(".startswith(")
            || after.starts_with(".includes(")
            || after.starts_with(".indexof(")
            || after.starts_with(".match(")
            || after.starts_with(".search(")
        {
            weak = true;
        }
        // Strong: exact comparison on either side.
        if after.starts_with("===")
            || after.starts_with("!==")
            || after.starts_with("==")
            || after.starts_with("!=")
            || before.ends_with("===")
            || before.ends_with("!==")
            || before.ends_with("==")
            || before.ends_with("!=")
        {
            return OriginCheck::Strong;
        }
        // Strong: whitelist membership, `ALLOWED.includes(e.origin)` —
        // the origin is the argument, not the receiver. The text before
        // `.origin` ends with the receiver expression and `(` plus the
        // event parameter name.
        if (before.contains(".includes(") || before.contains(".indexof("))
            && !before.ends_with(".origin")
        {
            // Ensure the includes/indexOf call is the innermost one
            // before this occurrence (no closing paren since it opened).
            let call_at = before.rfind(".includes(").max(before.rfind(".indexof("));
            if let Some(call_at) = call_at {
                if !before[call_at..].contains(')') {
                    return OriginCheck::Strong;
                }
            }
        }
        search_from = at + ".origin".len();
    }
    if weak {
        OriginCheck::Weak
    } else {
        OriginCheck::None
    }
}
