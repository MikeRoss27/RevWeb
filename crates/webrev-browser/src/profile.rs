// crates/webrev-browser/src/profile.rs
//! A disposable browser profile: a throwaway user-data directory plus the
//! launch configuration and the init script that normalises the most trivial
//! headless-automation tells.

use crate::policy::InteractionPolicy;
use chromiumoxide::browser::BrowserConfig;
use std::path::Path;
use tempfile::TempDir;
use webrev_core::{AuthConfig, OpsecConfig, Result, Scope, WebrevError};

/// Per-run browser identity. The `TempDir` is deleted when the profile drops,
/// so no cookies, cache, or local storage survive a run.
pub struct BrowserProfile {
    pub timezone: String,
    pub locale: String,
    /// Optional `(latitude, longitude)` geolocation override.
    pub geolocation: Option<(f64, f64)>,
    /// Seed for deterministic, per-run fingerprint jitter (WebGL vendor, etc.).
    pub fingerprint_seed: u64,
    /// Optional egress proxy (`--proxy-server`).
    pub proxy: Option<String>,
    /// Authentication material, injected per request only to `auth_origins`.
    pub auth: AuthConfig,
    /// Exact seeded origins `auth` may be sent to (empty: derive from the
    /// dynamic seed URL at run time).
    pub auth_origins: Vec<String>,
    /// Authorization boundary applied to every browser request.
    pub scope: Option<Scope>,
    /// Interaction policy. Defaults to `Explore` unauthenticated and
    /// `ObserveOnly` when operator credentials are attached (see
    /// [`InteractionPolicy::default_for`]); `with_interaction_policy`
    /// overrides explicitly.
    pub interaction_policy: InteractionPolicy,
    /// DOM Invader lite (TECH-5/9): sink hooks + canary probes.
    /// `None` (default) follows the interaction policy — on in
    /// `Explore`, off in `ObserveOnly`, so an authenticated
    /// observation session never gets active canary injection
    /// without the explicit opt-in (`--dom-invader`).
    pub dom_invader: Option<bool>,
    /// Whether Chromium's sandbox is enabled for this profile.
    pub sandbox: SandboxDecision,
    profile_dir: TempDir,
}

/// Whether Chromium launches sandboxed, and why not when it does not.
///
/// The sandbox is on by default: the browser renders hostile content, so
/// `--no-sandbox` must never be the silent norm. It is disabled only when
/// the environment cannot support it (running as root, where Chromium
/// refuses to start sandboxed) or the operator explicitly opts out with
/// `WEBREV_BROWSER_NO_SANDBOX=1`; both are signalled with a warning at
/// launch. `WEBREV_BROWSER_NO_SANDBOX=0` forces it on even as root (the
/// launch will then fail rather than fall back). If a sandboxed launch
/// still fails (e.g. a container without user namespaces), the pool
/// retries once unsandboxed with a warning — see `pool.rs`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SandboxDecision {
    pub enabled: bool,
    /// The operator forced this choice via the environment; a failed
    /// launch must not silently fall back.
    pub explicit: bool,
    /// Why the sandbox is off, for the launch warning.
    pub reason: Option<&'static str>,
}

impl SandboxDecision {
    /// Decide from the `WEBREV_BROWSER_NO_SANDBOX` override and whether
    /// the process runs as root.
    #[must_use]
    pub fn decide(env_override: Option<&str>, running_as_root: bool) -> Self {
        match env_override {
            Some("1" | "true") => Self {
                enabled: false,
                explicit: true,
                reason: Some("WEBREV_BROWSER_NO_SANDBOX=1"),
            },
            Some("0" | "false") => Self {
                enabled: true,
                explicit: true,
                reason: None,
            },
            _ if running_as_root => Self {
                enabled: false,
                explicit: false,
                reason: Some("running as root (Chromium cannot sandbox as root)"),
            },
            _ => Self {
                enabled: true,
                explicit: false,
                reason: None,
            },
        }
    }

    fn from_environment() -> Self {
        let env = std::env::var("WEBREV_BROWSER_NO_SANDBOX").ok();
        Self::decide(env.as_deref(), running_as_root())
    }
}

/// Effective uid 0 check without a libc dependency: `/proc/self/status`
/// on Linux, `USER`/`LOGNAME` as a weak fallback elsewhere.
fn running_as_root() -> bool {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        if let Some(uid) = parse_uid_line(&status) {
            return uid == 0;
        }
    }
    std::env::var_os("USER").is_some_and(|user| user == "root")
}

/// The effective uid from a `/proc/self/status` body (`Uid:\treal\teff\t…`).
fn parse_uid_line(status: &str) -> Option<u32> {
    let line = status.lines().find(|line| line.starts_with("Uid:"))?;
    line.split_whitespace().nth(2)?.parse().ok()
}

impl BrowserProfile {
    /// Build a default profile, taking the proxy from the opsec egress policy.
    pub fn from_opsec(opsec: &OpsecConfig) -> Result<Self> {
        opsec.auth.validate()?;
        if !opsec.egress.allow_direct && opsec.egress.proxy.is_none() {
            return Err(WebrevError::Config(
                "browser egress requires an upstream proxy when direct egress is disabled"
                    .to_owned(),
            ));
        }
        let profile_dir = tempfile::Builder::new()
            .prefix("webrev-profile-")
            .tempdir()
            .map_err(WebrevError::Io)?;
        Ok(Self {
            timezone: "UTC".to_owned(),
            locale: "en-US".to_owned(),
            geolocation: None,
            fingerprint_seed: rand::random(),
            proxy: opsec.egress.proxy.clone(),
            auth: opsec.auth.clone(),
            auth_origins: opsec.auth_origins.clone(),
            scope: None,
            interaction_policy: InteractionPolicy::default_for(!opsec.auth.is_empty(), false),
            dom_invader: None,
            sandbox: SandboxDecision::from_environment(),
            profile_dir,
        })
    }

    #[must_use]
    pub fn with_scope(mut self, scope: Scope) -> Self {
        self.scope = Some(scope);
        self
    }

    /// Disable driven interactions and refuse potentially mutating HTTP methods.
    /// GET requests and page scripts can still have application side effects.
    #[must_use]
    pub fn with_interaction_policy(mut self, policy: InteractionPolicy) -> Self {
        self.interaction_policy = policy;
        self
    }

    /// Explicitly enable/disable DOM Invader lite, overriding the
    /// policy-derived default.
    #[must_use]
    pub fn with_dom_invader(mut self, enabled: bool) -> Self {
        self.dom_invader = Some(enabled);
        self
    }

    /// Effective DOM Invader state for this profile's policy.
    #[must_use]
    pub fn dom_invader_enabled(&self) -> bool {
        self.dom_invader
            .unwrap_or(self.interaction_policy == InteractionPolicy::Explore)
    }

    /// Path to the disposable user-data directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.profile_dir.path()
    }

    /// Build the `chromiumoxide` launch configuration for this profile.
    pub fn to_config(&self) -> Result<BrowserConfig> {
        self.build_config(self.proxy.as_deref())
    }

    /// Pool-only configuration: every HTTP/CONNECT/WebSocket request traverses
    /// the lifetime-bound scope guard, including Chromium's implicit loopback bypass.
    pub(crate) fn to_config_with_proxy(&self, proxy: &str) -> Result<BrowserConfig> {
        self.build_config(Some(proxy))
    }

    fn build_config(&self, proxy: Option<&str>) -> Result<BrowserConfig> {
        self.build_config_with_sandbox(proxy, self.sandbox.enabled)
    }

    /// Launch configuration with an explicit sandbox choice; the pool's
    /// one-shot fallback after a failed sandboxed launch uses this.
    pub(crate) fn build_config_with_sandbox(
        &self,
        proxy: Option<&str>,
        sandbox_enabled: bool,
    ) -> Result<BrowserConfig> {
        let mut builder = BrowserConfig::builder()
            .user_data_dir(self.profile_dir.path())
            .enable_request_intercept()
            .arg(("lang", self.locale.as_str()))
            // Chrome exposes automation via this blink feature; disabling it is
            // the standard, documented way to avoid being blocked outright.
            .arg(("disable-blink-features", "AutomationControlled"));
        if !sandbox_enabled {
            builder = builder.no_sandbox();
        }
        for (key, value) in launch_args(proxy) {
            builder = match value {
                Some(value) => builder.arg((key, value.as_str())),
                None => builder.arg(key),
            };
        }
        builder.build().map_err(WebrevError::Browser)
    }

    /// JavaScript injected before any page script runs, smoothing over the
    /// cheapest headless tells so legitimate analysis is not refused.
    #[must_use]
    pub fn init_script(&self) -> String {
        let vendor = if self.fingerprint_seed.is_multiple_of(2) {
            "Intel Inc."
        } else {
            "Google Inc."
        };
        let popup_block = if self.interaction_policy == InteractionPolicy::ObserveOnly {
            // ObserveOnly cannot intercept popup targets, so do not let the
            // page open them in the first place (the target guard in
            // dynamic.rs closes any that still appear).
            "window.open = () => null;"
        } else {
            ""
        };
        format!(
            r"(() => {{
  {popup_block}
  Object.defineProperty(navigator, 'webdriver', {{ get: () => undefined }});
  Object.defineProperty(navigator, 'languages', {{ get: () => ['{lang}', 'en'] }});
  window.chrome = window.chrome || {{ runtime: {{}} }};
  const VENDOR = '{vendor}';
  const getParameter = WebGLRenderingContext.prototype.getParameter;
  WebGLRenderingContext.prototype.getParameter = function (p) {{
    if (p === 37445) return VENDOR;            // UNMASKED_VENDOR_WEBGL
    if (p === 37446) return 'webrev-renderer'; // UNMASKED_RENDERER_WEBGL
    return getParameter.call(this, p);
  }};
}})();",
            lang = self.locale,
            vendor = vendor,
        )
    }
}

/// Extra Chromium flags for a launch, as `(key, Option<value>)` pairs
/// (chromiumoxide prepends `--` itself).
///
/// When a proxy is configured — in practice always, since the pool routes
/// the browser through the scoped egress proxy — WebRTC and QUIC are
/// pinned to the proxy path: WebRTC's non-proxied UDP would reveal the
/// real IP and reach destinations outside the egress boundary, and QUIC
/// (UDP) cannot traverse the HTTP proxy at all, so it is disabled rather
/// than allowed to bypass it. DNS prefetch is off for the same reason:
/// name resolution belongs to the proxy. Without a proxy none of this
/// applies and navigation is unchanged.
fn launch_args(proxy: Option<&str>) -> Vec<(&'static str, Option<String>)> {
    let Some(proxy) = proxy else {
        return Vec::new();
    };
    vec![
        ("proxy-server", Some(proxy.to_owned())),
        ("proxy-bypass-list", Some("<-loopback>".to_owned())),
        (
            "force-webrtc-ip-handling-policy",
            Some("disable_non_proxied_udp".to_owned()),
        ),
        ("enforce-webrtc-ip-permission-check", None),
        ("disable-quic", None),
        ("dns-prefetch-disable", None),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_egress_disabled_requires_upstream() {
        let mut opsec = OpsecConfig::default();
        opsec.egress.allow_direct = false;
        assert!(BrowserProfile::from_opsec(&opsec).is_err());
        opsec.egress.proxy = Some("http://127.0.0.1:8080".to_owned());
        assert!(BrowserProfile::from_opsec(&opsec).is_ok());
    }

    #[test]
    fn sandbox_defaults_on_and_only_root_or_opt_out_disables_it() {
        assert!(SandboxDecision::decide(None, false).enabled);
        let root = SandboxDecision::decide(None, true);
        assert!(!root.enabled && !root.explicit && root.reason.is_some());
        let opt_out = SandboxDecision::decide(Some("1"), false);
        assert!(!opt_out.enabled && opt_out.explicit);
        let forced = SandboxDecision::decide(Some("0"), true);
        assert!(
            forced.enabled && forced.explicit,
            "explicit force wins over root"
        );
        assert!(SandboxDecision::decide(Some("garbage"), false).enabled);
        assert_eq!(
            parse_uid_line("Name:\tx\nUid:\t1000\t1000\t1000\t1000\n"),
            Some(1000)
        );
        assert_eq!(parse_uid_line("Uid:\t0\t0\t0\t0\n"), Some(0));
        assert_eq!(parse_uid_line("no uid here"), None);
    }

    #[test]
    fn proxied_launch_pins_webrtc_and_quic_to_the_proxy() {
        let args = launch_args(Some("http://127.0.0.1:9999"));
        let keys: Vec<_> = args.iter().map(|(key, _)| *key).collect();
        assert!(keys.contains(&"proxy-server"));
        assert!(keys.contains(&"disable-quic"));
        assert!(keys.contains(&"dns-prefetch-disable"));
        assert!(args.iter().any(|(key, value)| {
            *key == "force-webrtc-ip-handling-policy"
                && value.as_deref() == Some("disable_non_proxied_udp")
        }));
        assert!(
            launch_args(None).is_empty(),
            "no proxy: navigation flags unchanged"
        );
    }

    #[test]
    fn authenticated_profile_defaults_to_observe_only() {
        let mut opsec = OpsecConfig::default();
        assert_eq!(
            BrowserProfile::from_opsec(&opsec)
                .unwrap()
                .interaction_policy,
            InteractionPolicy::Explore
        );
        opsec.auth.bearer = Some("token".into());
        let profile = BrowserProfile::from_opsec(&opsec).unwrap();
        assert_eq!(profile.interaction_policy, InteractionPolicy::ObserveOnly);
        assert!(profile.init_script().contains("window.open = () => null"));
        let exploring = profile.with_interaction_policy(InteractionPolicy::Explore);
        assert!(!exploring.init_script().contains("window.open"));
    }

    #[test]
    fn config_builds_and_init_script_patches_webdriver() {
        let profile = BrowserProfile::from_opsec(&OpsecConfig::default()).expect("profile");
        // Building requires a locally installed browser binary, even though it
        // does not launch it. Validate either successful config or the exact
        // missing-browser diagnostic so non-browser CI remains deterministic.
        if let Err(error) = profile.to_config() {
            assert!(error
                .to_string()
                .contains("Could not auto detect a chrome executable"));
        }
        let script = profile.init_script();
        assert!(script.contains("navigator, 'webdriver'"));
        assert!(script.contains("en-US"));
        assert!(profile.path().exists());
    }
}
