//! Sink recognition and traced-flow recording: assignments and calls
//! that put a tainted value into HTML, code or navigation contexts.

use super::super::ast::{member_expr_path, member_prop_name, object_is_document, span_tuple};
use super::super::sinks::{is_event_handler_attribute, nav_sink};
use super::super::sources::Tier;
use super::{
    expanded_args, is_navigation_assignment, receiver_is_jquery, SinkContext, Taint, TaintVisitor,
};
use swc_core::common::Spanned;
use swc_core::ecma::ast::{
    AssignExpr, AssignOp, AssignTarget, CallExpr, Callee, Expr, ExprOrSpread, Lit, MemberExpr,
    SimpleAssignTarget,
};

impl TaintVisitor {
    /// Record a traced `source -> sink` flow in a code context (the
    /// conservative default: an HTML-encoded value is still dangerous).
    pub(in super::super) fn trace(
        &mut self,
        taint: Taint,
        sink: &str,
        span: swc_core::common::Span,
    ) {
        self.trace_ctx(taint, sink, span, SinkContext::Code);
    }

    /// Record a traced flow, suppressing contextually-encoded values only
    /// where the encoding actually neutralises them (HTML sinks).
    /// Confidence: `High` only for a direct, directly-controllable source;
    /// laundered values and conditional sources (storage/cookie/...) are
    /// `Medium`.
    #[allow(clippy::needless_pass_by_value)] // callers hand over the classified value
    pub(in super::super) fn trace_ctx(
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
                // Unknown provenance (PR3 #76): base + sink points
                // only, which stays `Low` (43 HTML/code, 35 nav).
                Tier::Unverified => webrev_core::SourceTier::Unknown,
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

    /// Handle the sink logic of an assignment. `=` and the appending /
    /// fallback compound ops (`+=`, `||=`, `&&=`, `??=`) can all put a
    /// tainted value into the sink (`el.innerHTML += location.hash`);
    /// numeric compound ops cannot.
    pub(in super::super) fn assign_sink(&mut self, assign: &AssignExpr) {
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
    pub(in super::super) fn assign_var(&mut self, assign: &AssignExpr) {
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

    /// Taint of the first positional argument, if any.
    fn first_arg_taint(&self, call: &CallExpr) -> Option<Taint> {
        call.args
            .first()
            .filter(|arg| arg.spread.is_none())
            .and_then(|arg| self.classify(&arg.expr))
    }

    /// Handle the sink logic of a call expression.
    pub(in super::super) fn call_sink(&mut self, call: &CallExpr) {
        if let Callee::Expr(callee) = &call.callee {
            let args = expanded_args(&call.args);
            if let Some(function) = self
                .resolve_callable(callee)
                .filter(|_| args.iter().all(|arg| arg.spread.is_none()))
            {
                for (index, suffix, sink, context) in function.sinks {
                    let Some(arg) = args.get(index).filter(|arg| arg.spread.is_none()) else {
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

    pub(in super::super) fn member_call_sink(&mut self, call: &CallExpr, m: &MemberExpr) {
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
                    super::super::sources::global_tail(p),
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
