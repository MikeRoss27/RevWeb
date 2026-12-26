//! Public probe entry points on [`ProbeClient`]: GET variants and the
//! two literal-POST exceptions. All of them funnel into the single
//! scope/budget/pacing gate in the parent module.

use super::{ProbeClient, ProbeResponse};
use webrev_core::AuthConfig;

impl ProbeClient<'_> {
    /// No redirects, retries, cookie jar or ambient credentials. `auth=false`
    /// omits every mission header; URL query material is still part of the URL.
    pub async fn get(&self, url: &str, auth: bool, origin: Option<&str>) -> Option<ProbeResponse> {
        let headers = self.mission_headers(url, auth);
        self.with_retry(url, headers.as_deref(), origin, None, None, None)
            .await
    }

    /// GET with one extra header (mining candidate, or the
    /// `Cache-Control: no-cache` every mining request carries).
    /// The name and value are validated here as a second gate: an
    /// invalid token or a value with control characters is refused
    /// before any request, recorded inconclusive under `check`, and
    /// mission auth still rides only to seeded origins. The caller
    /// filters standard/dangerous names.
    pub async fn get_with_header(
        &self,
        url: &str,
        auth: bool,
        name: &str,
        value: &str,
        check: &'static str,
    ) -> Option<ProbeResponse> {
        if !crate::wordlists::is_header_token(name) || value.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            self.inconclusive(check);
            return None;
        }
        let headers = self.mission_headers(url, auth);
        self.with_retry(
            url,
            headers.as_deref(),
            None,
            None,
            None,
            Some((name, value)),
        )
        .await
    }

    /// Send a bounded GET under an explicitly supplied account (BOLA: the
    /// account material exists to replay captured requests to their captured
    /// origins, gated by the explicit scope the CLI authorized). The same
    /// scope, DNS pinning, request budget and redirect policy apply.
    pub async fn get_as(&self, url: &str, account: &AuthConfig) -> Option<ProbeResponse> {
        let headers = account.effective_headers();
        self.with_retry(url, Some(&headers), None, None, None, None)
            .await
    }

    /// Send a single fixed, literal JSON POST body — the sole POST exception
    /// in an otherwise GET-only probe client (see `docs/security.md`, "Probe
    /// behavior"). `body` is typed `&'static str` on purpose: only a
    /// compile-time constant can be passed, never a runtime value built from
    /// a response or URL, so this can never become an arbitrary-body POST.
    /// Its only caller sends the standard, read-only GraphQL introspection
    /// query.
    pub async fn post_literal(
        &self,
        url: &str,
        auth: bool,
        body: &'static str,
    ) -> Option<ProbeResponse> {
        let headers = self.mission_headers(url, auth);
        self.with_retry(url, headers.as_deref(), None, Some(body), None, None)
            .await
    }

    /// Like [`Self::post_literal`], with a fixed `Accept` header added. The
    /// MCP Streamable HTTP transport requires `Accept: application/json,
    /// text/event-stream` and many servers answer 406 without it; `accept`
    /// is `&'static str` for the same reason `body` is — only a compile-time
    /// constant can ever be sent, never a runtime-built header value.
    pub async fn post_literal_with_accept(
        &self,
        url: &str,
        auth: bool,
        body: &'static str,
        accept: &'static str,
    ) -> Option<ProbeResponse> {
        let headers = self.mission_headers(url, auth);
        self.with_retry(
            url,
            headers.as_deref(),
            None,
            Some(body),
            Some(accept),
            None,
        )
        .await
    }
}
