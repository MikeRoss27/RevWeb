// crates/webrev-extract/src/extractors/metadata/domsinks/sources.rs
//! Taint-source catalogue: which expressions are attacker-controllable.

/// How directly an attacker controls a source's value.
///
/// `Direct` sources are set by whoever crafts the URL or sends the message
/// (`location.*`, `postMessage` data): a traced flow is a concrete DOM-XSS
/// candidate. `Conditional` sources need a prior write the attacker may or
/// may not control (web storage, cookies, `window.name`, referrer, history
/// state), a form field's current value (`form.value`, PR3 #72: the
/// same-page user typed it, so form-to-`innerHTML` is often self-XSS),
/// or a component prop (`component.prop`, PR3 #74: the caller may or
/// may not feed it from a real source):
/// the flow is real but its exploitability depends on that write, so
/// it is reported one confidence notch lower and tagged in the finding.
/// `Unverified` (PR3 #76) is weaker still: the parameter of a
/// top-level/exported function never called in its own file, whose
/// caller — and therefore the value's provenance — is unknown. It is
/// reported at `Low` confidence and measured separately from verified
/// flows, never pooled with them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Tier {
    Unverified,
    Conditional,
    #[default]
    Direct,
}

impl Tier {
    /// The more attacker-controlled of two tiers (union of two values).
    pub(super) fn max(self, other: Self) -> Self {
        if self >= other {
            self
        } else {
            other
        }
    }
}

/// Infer the tier of a stored/imported origin label (the label's head names
/// the source; transformations are appended after ` -> `).
pub(super) fn tier_of_origin(origin: &str) -> Tier {
    let head = origin.split(" -> ").next().unwrap_or(origin);
    match head {
        "function parameter (unverified caller)" => Tier::Unverified,
        "document.cookie" | "document.referrer" | "window.name" | "localStorage"
        | "sessionStorage" | "history.state" | "form.value" | "component.prop" => Tier::Conditional,
        _ if head.starts_with("localStorage") || head.starts_with("sessionStorage") => {
            Tier::Conditional
        }
        _ => Tier::Direct,
    }
}

/// `postMessage` receiver patterns, analysed specially for a nearby origin
/// check.
pub(super) const MESSAGE_PATTERNS: &[&str] = &[
    r#"(?i)addeventlistener\s*\(\s*['"]message['"]"#,
    r"(?i)\bonmessage\s*=[^=]",
];

/// Text hints for the conservative taint-AST gate. Matching is intentionally
/// broader than the AST model: comments, strings, or unrelated identifiers may
/// trigger a parse, but a possible source or sink must never be filtered out.
pub(super) const TAINT_SOURCE_HINTS: &[&str] = &[
    "location",
    // Broad identifiers also cover whitespace around member-access dots.
    "document",
    "window",
    "self",
    "localstorage",
    "sessionstorage",
    "history",
    // Covers the modeled `message` event parameter source even without a
    // global-object prefix (for example, `addEventListener(...)`).
    "message",
    ".data",
    // Form-value sources (PR3 #72): `….value` reads, `formData.get(…)`,
    // jQuery `$(…).val()`. `document` above already covers the
    // `document.getElementById/querySelector/forms` shapes.
    ".value",
    "formdata",
    ".val(",
    // Component props (PR3 #74): `props.*` / `this.props.*` reads,
    // React imports/wrappers, `dangerouslySetInnerHTML`, and JSX
    // markup (a JSX-returning function is a component even when its
    // props are destructured and the word `props` never appears).
    "props",
    "react",
    "__html",
    // JSX-return shapes (not bare `</`, which static HTML strings
    // in sink assignments also contain).
    "return <",
    "=> <",
    "? <",
    ": <",
    "&& <",
    // Unverified-caller parameters (PR3 #76): a top-level/exported
    // function never called in-file is itself the potential source,
    // so a sink inside any function/arrow literal must reach the AST
    // pass even when no modeled source word appears.
    "function",
    "=>",
];

/// Plain pass-through calls: taint and its context flags are preserved.
pub(super) const TAINT_PRESERVING_CALLS: &[&str] = &["String"];

/// Contextual HTML encoders (bare-identifier form): the result is safe to
/// interpolate into HTML (`html_safe`) but remains dangerous as code or
/// as a navigation target, where HTML encoding does not neutralise a
/// script body or a `javascript:` scheme.
pub(super) const HTML_ENCODER_CALLS: &[&str] = &[
    "encodeURIComponent",
    "encodeURI",
    "escape",
    "btoa",
    "escapeHtml",
    "escapeHTML",
];

/// Decoders: they undo contextual encoding, so they clear `html_safe`
/// (decoding an encoded payload restores the markup).
pub(super) const DECODER_CALLS: &[&str] = &["decodeURIComponent", "decodeURI", "unescape", "atob"];

/// Member-path HTML encoders: `he.encode`/`he.escape` (he), `_.escape`
/// (lodash), `Sanitizer.escapeHTML` (native Sanitizer API).
pub(super) const HTML_ENCODER_PATHS: &[&str] = &[
    "he.encode",
    "he.escape",
    "_.escape",
    "lodash.escape",
    "Sanitizer.escapeHTML",
];

/// Full HTML sanitizers (bare-identifier form): sanitize-html's
/// conventional `sanitizeHtml`, js-xss's `xss`/`filterXSS`. A bare
/// `sanitize(...)` is deliberately *not* recognised: the name alone says
/// nothing about what a home-grown function does.
pub(super) const SANITIZER_CALLS: &[&str] = &["sanitizeHtml", "xss", "filterXSS"];

/// Full HTML sanitizers (member-path form): `DOMPurify`.
pub(super) const SANITIZER_PATHS: &[&str] = &["DOMPurify.sanitize", "window.DOMPurify.sanitize"];

/// Drop a `window.`/`self.` global prefix and fold `document.location` into
/// `location`, which the DOM defines as the same object.
pub(super) fn global_tail(path: &str) -> &str {
    let tail = path
        .strip_prefix("window.")
        .or_else(|| path.strip_prefix("self."))
        .unwrap_or(path);
    match tail.strip_prefix("document.") {
        Some(rest) if rest == "location" || rest.starts_with("location.") => rest,
        _ => tail,
    }
}

/// Map a member/identifier path to a canonical taint-source label and its
/// controllability tier, or `None`.
#[allow(clippy::match_same_arms)] // arms kept separate by source family for readability
pub(super) fn known_source(path: &str) -> Option<(String, Tier)> {
    let tail = global_tail(path);
    let had_prefix = path.starts_with("window.") || path.starts_with("self.");
    let (label, tier) = match tail {
        "location" => ("location", Tier::Direct),
        // The attacker-controllable parts of the URL. `location.origin`,
        // `.protocol`, `.host` etc. are constrained to the current origin's
        // own values and are deliberately not sources.
        "location.href" | "location.search" | "location.hash" | "location.pathname" => {
            (tail, Tier::Direct)
        }
        "document.URL" | "document.documentURI" | "document.baseURI" => (tail, Tier::Direct),
        // Conditional tier: referrer/cookie/history, and web storage —
        // the object itself and any stored key read back
        // (`localStorage.token`, `localStorage['token']`,
        // `localStorage.getItem('token')` via the method rule). The
        // mutating storage methods are not attacker-controlled values.
        "document.referrer" | "document.cookie" | "history.state" | "localStorage"
        | "sessionStorage" => (tail, Tier::Conditional),
        "name" if had_prefix => ("window.name", Tier::Conditional),
        _ if is_storage_read(tail) => (tail, Tier::Conditional),
        _ => return None,
    };
    Some((label.to_owned(), tier))
}

/// `localStorage.<key>` / `sessionStorage.<key>` reads (not the API methods).
fn is_storage_read(tail: &str) -> bool {
    let Some((store, key)) = tail.split_once('.') else {
        return false;
    };
    matches!(store, "localStorage" | "sessionStorage")
        && !key.contains('.')
        && !matches!(
            key,
            "getItem" | "setItem" | "removeItem" | "clear" | "key" | "length"
        )
}
