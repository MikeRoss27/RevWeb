//! Panic and stack-overflow containment for the swc parser.
//!
//! Every extractor parses attacker-controlled JavaScript. swc is a large third
//! party parser with internal assertions (fuzzing found `import"\n=\n/` tripping
//! one in the lexer), so a panic is treated like any other parse failure: the
//! input yields no AST and the callers' existing "unparseable" paths apply,
//! including the regex fallbacks. Without this a single hostile script could
//! unwind through the extractor and take the scan stage down with it.
//!
//! Depth is the sharper hazard: swc's recursive descent (and the recursive
//! `Visit` walk and `Drop` of the resulting AST) overflow the stack on
//! deeply nested input — measured in a debug build, ~500 nested parentheses
//! or blocks abort the process, and a stack overflow is not a panic, so
//! `catch_unwind` cannot contain it. [`guarded`] therefore refuses to parse
//! at all when a cheap lexical estimate of the nesting/chain depth exceeds
//! [`MAX_AST_DEPTH`]; the regex fallbacks still run on such files. The
//! estimate is deliberately conservative (it may skip the AST pass on a
//! pathological-but-harmless generated file) and deliberately approximate
//! (it is not a lexer: JSX text and exotic regex literals can skew it, in
//! the safe direction of skipping).

use std::panic::{catch_unwind, AssertUnwindSafe};
use swc_core::common::input::StringInput;
use swc_core::common::sync::Lrc;
use swc_core::common::{BytePos, FileName, SourceMap};
use swc_core::ecma::ast::{Module, ModuleItem};
use swc_core::ecma::parser::{EsSyntax, Parser, Syntax, TsSyntax};

/// Maximum estimated AST depth handed to swc. Real-world bundles nest far
/// shallower than this; the bound exists so parser/visitor/drop recursion
/// stays well inside a 2 MiB tokio worker stack even in debug builds.
pub(crate) const MAX_AST_DEPTH: usize = 256;

/// Which grammar accepted a source in the [`parse_js`] cascade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JsSyntaxKind {
    /// ES module with JSX and decorators enabled.
    EsModule,
    /// TypeScript without JSX (`.ts`).
    TypeScript,
    /// TypeScript with JSX (`.tsx`).
    Tsx,
    /// Classic script: `with`, top-level `return` (`CommonJS` wrapper) and
    /// other sloppy-mode constructs modules reject.
    EsScript,
}

/// One successful parse, shared by every AST extractor for a resource
/// (PERF-1: the body used to be cloned and re-parsed 4–5 times, with JSX
/// enabled for some extractors and not others).
pub(crate) struct ParsedJs {
    pub(crate) module: Module,
    /// Grammar that accepted the source; retained for diagnostics/tests.
    #[allow(dead_code)]
    pub(crate) kind: JsSyntaxKind,
}

/// Parse `body` once, trying grammars in an order guided by the resource
/// name's extension when known (source-map `sources` carry the original
/// `.ts`/`.tsx` names, which is exactly where module-only parsing used to
/// lose every flow — TECH-6).
///
/// Default order: ES module (JSX on) → TypeScript → TSX → classic script.
/// A grammar is accepted only on a clean parse: swc sometimes recovers
/// from errors and returns a partial AST with `take_errors` non-empty,
/// and accepting that from a *later* grammar would let e.g. the TS
/// grammar "succeed" on invalid JS and invent flows from a tree the
/// author never wrote. All grammars failing returns `None`; callers keep
/// their regex fallbacks. Depth refusal and parser panics are contained
/// the same way.
pub(crate) fn parse_js(body: &str, name_hint: Option<&str>) -> Option<ParsedJs> {
    if estimated_depth(body) > MAX_AST_DEPTH {
        return None;
    }
    for kind in cascade_order(name_hint) {
        if let Some(module) = try_parse(body, kind) {
            return Some(ParsedJs { module, kind });
        }
    }
    None
}

/// Grammar attempt order for a resource name/URL hint.
fn cascade_order(name_hint: Option<&str>) -> [JsSyntaxKind; 4] {
    use JsSyntaxKind::{EsModule, EsScript, Tsx, TypeScript};
    match extension_of(name_hint) {
        Some(Ext::Ts) => [TypeScript, Tsx, EsModule, EsScript],
        Some(Ext::Tsx) => [Tsx, TypeScript, EsModule, EsScript],
        Some(Ext::Jsx) => [EsModule, Tsx, TypeScript, EsScript],
        // CommonJS: top-level `return`/`with` are script grammar.
        Some(Ext::Cjs) => [EsScript, EsModule, TypeScript, Tsx],
        None => [EsModule, TypeScript, Tsx, EsScript],
    }
}

enum Ext {
    Ts,
    Tsx,
    Jsx,
    Cjs,
}

/// Recognised file extension of a URL or source-map source name, ignoring
/// query/fragment and case. `webpack://./src/App.tsx` and
/// `file.ts?vue&type=script` both yield their real extension. A miss only
/// reorders the cascade; it never skips a grammar.
fn extension_of(name_hint: Option<&str>) -> Option<Ext> {
    let name = name_hint?;
    let path = name.split(['?', '#']).next().unwrap_or(name);
    let file = path.rsplit('/').next().unwrap_or(path);
    let (_, ext) = file.rsplit_once('.')?;
    if ext.eq_ignore_ascii_case("ts")
        || ext.eq_ignore_ascii_case("mts")
        || ext.eq_ignore_ascii_case("cts")
    {
        Some(Ext::Ts)
    } else if ext.eq_ignore_ascii_case("tsx") {
        Some(Ext::Tsx)
    } else if ext.eq_ignore_ascii_case("jsx") {
        Some(Ext::Jsx)
    } else if ext.eq_ignore_ascii_case("cjs") {
        Some(Ext::Cjs)
    } else {
        None
    }
}

fn try_parse(body: &str, kind: JsSyntaxKind) -> Option<Module> {
    let syntax = match kind {
        JsSyntaxKind::EsModule => Syntax::Es(EsSyntax {
            jsx: true,
            decorators: true,
            ..EsSyntax::default()
        }),
        JsSyntaxKind::EsScript => Syntax::Es(EsSyntax {
            jsx: true,
            decorators: true,
            allow_return_outside_function: true,
            allow_super_outside_method: true,
            ..EsSyntax::default()
        }),
        JsSyntaxKind::TypeScript => Syntax::Typescript(TsSyntax {
            decorators: true,
            ..TsSyntax::default()
        }),
        JsSyntaxKind::Tsx => Syntax::Typescript(TsSyntax {
            tsx: true,
            decorators: true,
            ..TsSyntax::default()
        }),
    };
    let body = body.to_owned();
    catch_unwind(AssertUnwindSafe(move || {
        let cm: Lrc<SourceMap> = Lrc::default();
        let fm = cm.new_source_file(Lrc::new(FileName::Anon), body);
        let len = u32::try_from(fm.src.len()).ok()?;
        let mut parser = Parser::new(
            syntax,
            StringInput::new(&fm.src, BytePos(0), BytePos(len)),
            None,
        );
        let module = if kind == JsSyntaxKind::EsScript {
            let script = parser.parse_script().ok()?;
            Module {
                span: script.span,
                body: script.body.into_iter().map(ModuleItem::Stmt).collect(),
                shebang: script.shebang,
            }
        } else {
            parser.parse_module().ok()?
        };
        // Recovered-error ASTs are not evidence (see `parse_js`).
        if parser.take_errors().is_empty() {
            Some(module)
        } else {
            None
        }
    }))
    .ok()
    .flatten()
}

/// Lexical estimate of the deepest AST the source would produce: the
/// maximum bracket nesting, or the longest operator/member chain in one
/// comma/semicolon-free segment (`a+a+…`, `a.b.c…`, `a?b:a?b:…`,
/// `a=>a=>…`, JSX `<div><div>…`), whichever is larger. Strings, comments,
/// template-literal text and (heuristically) regex literals are skipped so
/// brackets inside them do not count.
#[allow(clippy::too_many_lines)] // one lexical scanner; splitting would scatter its state
pub(crate) fn estimated_depth(source: &str) -> usize {
    let bytes = source.as_bytes();
    let mut i = 0usize;
    let mut bracket_depth = 0usize;
    let mut max_depth = 0usize;
    // Operator/member chain length in the current segment.
    let mut chain = 0usize;
    // Stack of template-literal states: `true` while inside `${ … }`
    // (code), tracking the bracket depth at which the interpolation opened.
    let mut templates: Vec<usize> = Vec::new();
    // Whether the previous significant token can end an expression, which
    // decides if `/` starts a regex literal or is division.
    let mut prev_ends_expr = false;
    // Open JSX elements (bracket depth at which each opened); a flat
    // sibling list is not deep, only nesting is. Tags themselves are
    // scanned by the main loop (not skipped) so attribute expressions
    // `{((((…))))}` / `{1+1+…}` count toward the depth estimate.
    let mut jsx_elements: Vec<usize> = Vec::new();
    // JSX tags currently being scanned: (bracket depth, closing, self-closing).
    let mut jsx_tags: Vec<(usize, bool, bool)> = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        let next = bytes.get(i + 1).copied().unwrap_or(0);
        match b {
            // JSX self-closing marker inside a tag being scanned.
            b'/' if next == b'>'
                && jsx_tags
                    .last()
                    .is_some_and(|(depth, _, _)| *depth == bracket_depth) =>
            {
                if let Some(tag) = jsx_tags.last_mut() {
                    tag.2 = true;
                }
                prev_ends_expr = false;
                i += 1;
            }
            // Comments.
            b'/' if next == b'/' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if next == b'*' => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
            }
            // Regex literal (only where an expression can start).
            b'/' if !prev_ends_expr => {
                i += 1;
                let mut in_class = false;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' => i += 1,
                        b'[' => in_class = true,
                        b']' => in_class = false,
                        b'/' if !in_class => break,
                        b'\n' => break,
                        _ => {}
                    }
                    i += 1;
                }
                i = (i + 1).min(bytes.len());
                // Flags.
                while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                    i += 1;
                }
                prev_ends_expr = true;
            }
            // Strings.
            b'\'' | b'"' => {
                let quote = b;
                i += 1;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' => i += 1,
                        c if c == quote => break,
                        b'\n' => break,
                        _ => {}
                    }
                    i += 1;
                }
                i = (i + 1).min(bytes.len());
                prev_ends_expr = true;
            }
            // Template literal start.
            b'`' => {
                i += 1;
                loop {
                    if i >= bytes.len() {
                        break;
                    }
                    match bytes[i] {
                        b'\\' => i += 2,
                        b'`' => {
                            i += 1;
                            break;
                        }
                        b'$' if bytes.get(i + 1) == Some(&b'{') => {
                            // Interpolation: back to code until the matching
                            // `}` at this bracket depth.
                            bracket_depth += 1;
                            max_depth = max_depth.max(bracket_depth);
                            templates.push(bracket_depth);
                            i += 2;
                            break;
                        }
                        _ => i += 1,
                    }
                }
                prev_ends_expr = true;
            }
            b'(' | b'[' | b'{' => {
                bracket_depth += 1;
                max_depth = max_depth.max(bracket_depth);
                prev_ends_expr = false;
                i += 1;
            }
            b')' | b']' | b'}' => {
                if b == b'}' && templates.last() == Some(&bracket_depth) {
                    // End of a template interpolation: resume template text.
                    templates.pop();
                    bracket_depth = bracket_depth.saturating_sub(1);
                    i += 1;
                    loop {
                        if i >= bytes.len() {
                            break;
                        }
                        match bytes[i] {
                            b'\\' => i += 2,
                            b'`' => {
                                i += 1;
                                break;
                            }
                            b'$' if bytes.get(i + 1) == Some(&b'{') => {
                                bracket_depth += 1;
                                max_depth = max_depth.max(bracket_depth);
                                templates.push(bracket_depth);
                                i += 2;
                                break;
                            }
                            _ => i += 1,
                        }
                    }
                    prev_ends_expr = true;
                    continue;
                }
                bracket_depth = bracket_depth.saturating_sub(1);
                // A closing brace also ends the current chain segment
                // (statement/block boundary); `)`/`]` do not, so
                // `(a)+(a)+…` still counts as one deep chain.
                if b == b'}' {
                    chain = 0;
                }
                prev_ends_expr = true;
                i += 1;
            }
            // Segment boundaries reset the chain estimate.
            b';' | b',' => {
                chain = 0;
                prev_ends_expr = false;
                i += 1;
            }
            // Member access / spread.
            b'.' => {
                let in_tag = jsx_tags
                    .last()
                    .is_some_and(|(depth, _, _)| *depth == bracket_depth);
                if !in_tag {
                    chain += 1;
                    max_depth = max_depth.max(chain);
                }
                prev_ends_expr = false;
                i += 1;
            }
            // JSX element open/close where an expression can start
            // (`return <div>…`), or as a child of an open element;
            // after a value elsewhere, `<` is comparison instead. The
            // tag body is scanned by the main loop so attribute
            // expressions contribute their real depth.
            b'<' if ((next == b'/'
                && jsx_elements.last() == Some(&bracket_depth)
                && jsx_tags.is_empty())
                || (!prev_ends_expr && (next.is_ascii_alphabetic() || next == b'>'))
                || (jsx_elements.last() == Some(&bracket_depth)
                    && jsx_tags.is_empty()
                    && (next.is_ascii_alphabetic() || next == b'>'))) =>
            {
                let closing = next == b'/';
                jsx_tags.push((bracket_depth, closing, false));
                max_depth = max_depth.max(bracket_depth + jsx_elements.len() + 1);
                prev_ends_expr = false;
                i += if closing { 2 } else { 1 };
            }
            // End of a JSX tag being scanned at this bracket depth.
            b'>' if jsx_tags
                .last()
                .is_some_and(|(depth, _, _)| *depth == bracket_depth) =>
            {
                let (_, closing, self_closing) = jsx_tags.pop().unwrap_or((0, false, false));
                if closing {
                    jsx_elements.pop();
                    prev_ends_expr = true;
                } else if self_closing {
                    prev_ends_expr = true;
                } else {
                    jsx_elements.push(bracket_depth);
                    max_depth = max_depth.max(bracket_depth + jsx_elements.len());
                    prev_ends_expr = false;
                }
                i += 1;
            }
            // Binary/unary/assignment/ternary/arrow operators: each one in
            // a segment can add a level of AST depth. Multi-character
            // operators count once.
            b'+' | b'-' | b'*' | b'%' | b'|' | b'&' | b'^' | b'~' | b'!' | b'?' | b':' | b'='
            | b'<' | b'>' | b'/' => {
                // `=>` is one operator; `==`/`===`/`<=`/`>=`/`!=`/`&&`/`||`/
                // `??`/`**`/`<<`/`>>`/`+=`-style compounds likewise.
                let mut width = 1;
                while i + width < bytes.len()
                    && matches!(
                        bytes[i + width],
                        b'=' | b'&' | b'|' | b'?' | b'*' | b'<' | b'>'
                    )
                    && width < 3
                {
                    width += 1;
                }
                let in_tag = jsx_tags
                    .last()
                    .is_some_and(|(depth, _, _)| *depth == bracket_depth);
                if !in_tag {
                    chain += 1;
                    max_depth = max_depth.max(chain);
                }
                prev_ends_expr = false;
                i += width;
            }
            _ if b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80 => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric()
                        || bytes[i] == b'_'
                        || bytes[i] == b'$'
                        || bytes[i] >= 0x80)
                {
                    i += 1;
                }
                // Keyword operators nest like symbolic ones
                // (`typeof typeof …`, `a instanceof B instanceof …`).
                if matches!(
                    &source[start..i],
                    "typeof" | "void" | "delete" | "await" | "yield" | "instanceof" | "in" | "of"
                ) {
                    chain += 1;
                    max_depth = max_depth.max(chain);
                }
                // Keywords after which an expression (or JSX element, or
                // regex) can start do not end an expression.
                prev_ends_expr = !matches!(
                    &source[start..i],
                    "return"
                        | "case"
                        | "typeof"
                        | "void"
                        | "delete"
                        | "in"
                        | "of"
                        | "instanceof"
                        | "new"
                        | "yield"
                        | "await"
                        | "else"
                        | "do"
                );
            }
            _ => {
                i += 1;
            }
        }
        if max_depth > MAX_AST_DEPTH {
            return max_depth;
        }
    }
    max_depth
}

#[cfg(test)]
mod tests {
    use super::{estimated_depth, parse_js, JsSyntaxKind, MAX_AST_DEPTH};

    #[test]
    fn cascade_parses_each_grammar() {
        // Plain module JS.
        let p = parse_js(
            "import x from './x.js'; el.innerHTML = location.hash;",
            None,
        )
        .expect("module");
        assert_eq!(p.kind, JsSyntaxKind::EsModule);
        // TypeScript annotations (source-map original): module grammar
        // rejects, TS accepts. Extension hint and no hint both work.
        let ts = "const el: HTMLElement = document.body; el.innerHTML = location.hash;";
        assert_eq!(
            parse_js(ts, Some("webpack://./src/app.ts")).map(|p| p.kind),
            Some(JsSyntaxKind::TypeScript)
        );
        assert_eq!(
            parse_js(ts, None).map(|p| p.kind),
            Some(JsSyntaxKind::TypeScript)
        );
        // TSX: generic arrow + JSX needs the tsx grammar.
        let tsx = "const f = <T,>(v: T) => <div>{String(v)}</div>; \
                   const el = document.body; el.innerHTML = location.hash;";
        assert_eq!(
            parse_js(tsx, Some("src/App.tsx")).map(|p| p.kind),
            Some(JsSyntaxKind::Tsx)
        );
        // Classic script: `with` and top-level `return` are not module
        // grammar.
        let script = "with (document) { body.innerHTML = location.hash; }";
        assert_eq!(
            parse_js(script, None).map(|p| p.kind),
            Some(JsSyntaxKind::EsScript)
        );
        let cjs = "if (!x) return; el.innerHTML = location.hash;";
        assert_eq!(
            parse_js(cjs, Some("index.cjs")).map(|p| p.kind),
            Some(JsSyntaxKind::EsScript)
        );
        // JSX in a plain .js module now parses for every extractor.
        assert!(parse_js("const el = <div className='x'/>;", Some("a.js")).is_some());
    }

    #[test]
    fn cascade_rejects_invalid_js_in_every_grammar() {
        // A later grammar must not "recover" invalid JS into an AST.
        for src in [
            "const x = ; el.innerHTML = location.hash;",
            "function f( { el.innerHTML = location.hash; }",
            "el.innerHTML = location.hash; }}}",
            "const s = 'unterminated; el.innerHTML = location.hash;",
        ] {
            assert!(parse_js(src, None).is_none(), "must reject: {src}");
            assert!(parse_js(src, Some("a.ts")).is_none(), "must reject: {src}");
            assert!(parse_js(src, Some("a.tsx")).is_none(), "must reject: {src}");
        }
    }

    #[test]
    fn deep_sources_are_refused_before_parsing() {
        for source in [
            format!(
                "el.innerHTML = {}location.hash{};",
                "(".repeat(100_000),
                ")".repeat(100_000)
            ),
            format!(
                "el.innerHTML = {};",
                vec!["location.hash"; 100_000].join("+")
            ),
            format!("el.innerHTML = location{};", ".hash".repeat(100_000)),
            format!(
                "{}el.innerHTML = location.hash;{}",
                "if(a){".repeat(100_000),
                "}".repeat(100_000)
            ),
            format!("const x = {};", vec!["a"; 100_000].join("=>")),
            format!("const x = {}a;", "typeof ".repeat(100_000)),
            format!("const x = a{};", " instanceof B".repeat(100_000)),
            format!(
                "const x = <div a={{{}1{}}} />;",
                "(".repeat(100_000),
                ")".repeat(100_000)
            ),
            format!("const x = <div a={{{}}} />;", vec!["1"; 100_000].join("+")),
            format!(
                "const x = é / {}a{} / 1;",
                "(".repeat(100_000),
                ")".repeat(100_000)
            ),
        ] {
            assert!(estimated_depth(&source) > MAX_AST_DEPTH);
            assert!(parse_js(&source, None).is_none());
        }
    }

    #[test]
    fn ordinary_code_and_brackets_in_strings_stay_under_the_bound() {
        for source in [
            "const s = '((((((((((((((';",
            "const t = `a ${b + `c ${d}`} e`;",
            "function f(a) { return a ? a.b.c : d.e; }",
            "const re = /[(]{2,}/g; const x = a / b / c;",
            // A long but segmented bundle-like statement list.
            &vec!["x = a + b + c;"; 5_000].join(" "),
            &format!(
                "el.innerHTML = {}location.hash{};",
                "(".repeat(64),
                ")".repeat(64)
            ),
            // Many flat JSX siblings are wide, not deep.
            &format!("const x = <div>{}</div>;", "<span>a</span>".repeat(500)),
        ] {
            assert!(
                estimated_depth(source) <= MAX_AST_DEPTH,
                "{source:.60} estimated {}",
                estimated_depth(source)
            );
        }
    }
}
