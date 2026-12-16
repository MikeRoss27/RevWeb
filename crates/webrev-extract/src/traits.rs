// crates/webrev-extract/src/traits.rs
//! The extractor abstraction and its input type.

use webrev_core::{Finding, SessionId};

/// What flavour of content an [`ExtractInput`] carries, so extractors can
/// cheaply opt out of inputs they do not understand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContentKind {
    /// An HTML document.
    Html,
    /// A JavaScript source file (external or inlined).
    JavaScript,
    /// A JSON document (web app manifest, webpack/Vite asset manifest, …).
    Json,
    /// A WebAssembly binary module.
    Wasm,
}

impl ContentKind {
    /// Lower-case label used in diagnostics (e.g. the extractor timing table).
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Html => "html",
            Self::JavaScript => "javascript",
            Self::Json => "json",
            Self::Wasm => "wasm",
        }
    }
}

/// One unit of content handed to the registry.
///
/// `Debug` is manual and redacted (RUST-8): the body is fetched
/// target content (secrets included) and headers can carry
/// `Set-Cookie`; only shape, sizes and header names are shown.
#[derive(Clone)]
pub struct ExtractInput {
    /// Session the resulting findings belong to.
    pub session_id: SessionId,
    /// Origin URL of this content, used for finding provenance. `None` for
    /// inline or synthetic content.
    pub url: Option<String>,
    pub kind: ContentKind,
    /// The raw body text. Empty for binary content (e.g. [`ContentKind::Wasm`]):
    /// a binary body is never lossily decoded to UTF-8, it is carried in
    /// [`bytes`](Self::bytes) instead.
    pub body: String,
    /// Response headers (`name`, `value`), when the content came over HTTP.
    /// Empty for inline/synthetic content. Used by the tech fingerprinter to
    /// read `Server`, `X-Powered-By`, `Set-Cookie`, etc.
    pub headers: Vec<(String, String)>,
    /// The raw, untouched bytes of this content, when it is binary (e.g. a
    /// fetched `.wasm` module). `None` for text content, where `body` already
    /// carries everything.
    pub bytes: Option<Vec<u8>>,
}

impl std::fmt::Debug for ExtractInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExtractInput")
            .field("session_id", &self.session_id)
            .field("url", &self.url.as_deref().map(webrev_core::redact_url))
            .field("kind", &self.kind)
            .field("body_len", &self.body.len())
            .field(
                "headers",
                &self.headers.iter().map(|(k, _)| k).collect::<Vec<_>>(),
            )
            .field("bytes_len", &self.bytes.as_ref().map(Vec::len))
            .finish()
    }
}

impl ExtractInput {
    #[must_use]
    pub fn new(
        session_id: SessionId,
        url: Option<String>,
        kind: ContentKind,
        body: impl Into<String>,
    ) -> Self {
        Self {
            session_id,
            url,
            kind,
            body: body.into(),
            headers: Vec::new(),
            bytes: None,
        }
    }

    /// Attach HTTP response headers.
    #[must_use]
    pub fn with_headers(mut self, headers: Vec<(String, String)>) -> Self {
        self.headers = headers;
        self
    }

    /// Attach the raw bytes of a binary body (e.g. a fetched `.wasm` module).
    #[must_use]
    pub fn with_bytes(mut self, bytes: Vec<u8>) -> Self {
        self.bytes = Some(bytes);
        self
    }
}

/// A single-responsibility extractor.
///
/// Implementations must be pure (no I/O, no interior mutability that affects
/// output) and cheap to call repeatedly: the registry may run every extractor
/// against every input. `Send + Sync` is required so the registry can live
/// inside an async pipeline stage shared across tasks.
pub trait Extractor: Send + Sync {
    /// Stable identifier, surfaced in logs and the TUI.
    fn name(&self) -> &'static str;

    /// Relative priority; higher runs (and is listed) first. Used to order the
    /// registry so higher-trust sources (AST) precede heuristics (regex).
    fn priority(&self) -> u8;

    /// Whether this extractor wants to process `input`.
    fn applies_to(&self, input: &ExtractInput) -> bool;

    /// Produce findings for `input`. Must return an empty vec rather than error
    /// when it simply finds nothing.
    fn extract(&self, input: &ExtractInput) -> Vec<Finding>;

    /// Whether this extractor consumes the registry's shared JS parse
    /// (PERF-1). When any applicable extractor wants it, the registry
    /// parses a JavaScript input once — one grammar cascade for all —
    /// instead of every AST extractor cloning the body and re-parsing.
    fn wants_js_ast(&self) -> bool {
        false
    }

    /// Like [`extract`](Self::extract), but `ast` carries the shared parse
    /// of `input.body` when the registry produced one (`None` when the
    /// body did not parse in any grammar, or the input is not JavaScript).
    /// Extractors that do not set [`wants_js_ast`](Self::wants_js_ast)
    /// never see a parse and keep the default. AST extractors override
    /// this and implement `extract` as parse-then-delegate so direct
    /// calls (tests, profiler) behave identically to registry runs.
    fn extract_with_js_ast(
        &self,
        input: &ExtractInput,
        _ast: Option<&swc_core::ecma::ast::Module>,
    ) -> Vec<Finding> {
        self.extract(input)
    }

    /// Whether this extractor also runs a cross-input batch pass
    /// (ARCH-7): after every input of a scan was extracted singly, the
    /// registry hands the retained inputs to
    /// [`extract_batch`](Self::extract_batch) once. Default: no batch
    /// pass, nothing is retained.
    fn wants_batch(&self) -> bool {
        false
    }

    /// Decide whether `input` is retained for the batch pass, pushing it
    /// onto `retained` when it is. Only called when
    /// [`wants_batch`](Self::wants_batch) is true; the extractor owns
    /// its retention bounds (count/bytes/shape) so callers never need to
    /// know which inputs a batch pass can use. Default retains nothing.
    fn retain_batch_input(&self, _retained: &mut Vec<ExtractInput>, _input: ExtractInput) {}

    /// Cross-input pass over the inputs retained by
    /// [`retain_batch_input`](Self::retain_batch_input), in input order.
    /// Findings are additional to the per-input ones; tagging them with
    /// a detector name is the extractor's job (the registry does not
    /// add one, unlike the per-input path). Default: no findings.
    fn extract_batch(&self, _inputs: &[ExtractInput]) -> Vec<Finding> {
        Vec::new()
    }
}
