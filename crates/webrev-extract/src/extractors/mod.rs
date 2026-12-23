//! Extractors grouped by responsibility.
mod endpoints;
mod metadata;
mod secrets;

pub(crate) use endpoints::inline_scripts;
pub use endpoints::{
    GhostEndpointExtractor, GraphQlExtractor, HtmlExtractor, JsAstExtractor, JsRegexExtractor,
    NextJsExtractor, SourceMapExtractor, SpaRouteExtractor,
};
pub(crate) use metadata::NuxtExtractor;
pub use metadata::{
    BucketExtractor, ConfigExtractor, CspExtractor, DomSinkExtractor, HeaderNameExtractor,
    ManifestExtractor, ParamExtractor, TechExtractor, WasmExtractor,
};
pub use secrets::{JwtExtractor, SecretExtractor};
