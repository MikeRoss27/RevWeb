// crates/webrev-browser/src/pool.rs
//! A small pool that bounds concurrent Chromium instances and reuses idle ones.

use crate::egress_proxy::ScopedEgressProxy;
use crate::policy::RefusalLog;
use crate::profile::BrowserProfile;
use chromiumoxide::cdp::browser_protocol::target::CreateTargetParams;
use chromiumoxide::{Browser, Page};
use futures::StreamExt;
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

/// Bounds on every pool lifecycle step (BUG-7): a hung Chromium must
/// never hang the scan, the shutdown, or a drop.
const LAUNCH_TIMEOUT: Duration = Duration::from_secs(30);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(10);
const WAIT_TIMEOUT: Duration = Duration::from_secs(10);
const KILL_TIMEOUT: Duration = Duration::from_secs(5);
/// How long `shutdown` waits for checked-out browsers to come back
/// before returning anyway (they are then closed on drop, never idled).
const SHUTDOWN_WAIT: Duration = Duration::from_secs(30);
use tokio::task::JoinHandle;
use webrev_core::{AuthConfig, Result, Scope, WebrevError};

/// A launched browser plus the task driving its CDP event loop.
struct BrowserEntry {
    browser: Browser,
    handler: JoinHandle<()>,
    identity: BrowserIdentity,
    egress: ScopedEgressProxy,
}

#[derive(PartialEq, Eq)]
struct BrowserIdentity {
    profile_path: PathBuf,
    scope: Scope,
    upstream: Option<String>,
    auth: AuthConfig,
}

impl BrowserIdentity {
    fn new(profile: &BrowserProfile, scope: &Scope) -> Self {
        Self {
            profile_path: profile.path().to_path_buf(),
            scope: scope.clone(),
            upstream: profile.proxy.clone(),
            auth: profile.auth.clone(),
        }
    }
}

/// Bounds the number of live browsers via a semaphore and keeps idle instances
/// for reuse. Cloning the handle shares the same pool.
#[derive(Clone)]
pub struct BrowserPool {
    idle: Arc<Mutex<Vec<BrowserEntry>>>,
    permits: Arc<Semaphore>,
    checked_out: Arc<AtomicUsize>,
    closing: Arc<AtomicUsize>,
    returned: Arc<Notify>,
    closed: Arc<AtomicBool>,
}

impl BrowserPool {
    /// Create a pool allowing at most `max` concurrent browsers (min 1).
    #[must_use]
    pub fn new(max: usize) -> Self {
        Self {
            idle: Arc::new(Mutex::new(Vec::new())),
            permits: Arc::new(Semaphore::new(max.max(1))),
            checked_out: Arc::new(AtomicUsize::new(0)),
            closing: Arc::new(AtomicUsize::new(0)),
            returned: Arc::new(Notify::new()),
            closed: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Acquire a browser, reusing an idle one or launching a fresh instance.
    /// Blocks (asynchronously) while the pool is at capacity.
    pub async fn acquire(&self, profile: &BrowserProfile) -> Result<PooledBrowser> {
        self.acquire_with_scope(profile, &profile.scope.clone().unwrap_or_default())
            .await
    }

    /// Reuse only a browser with the same disposable profile, scope and upstream.
    /// A scope-less `acquire` defaults to refusing all network destinations.
    pub async fn acquire_with_scope(
        &self,
        profile: &BrowserProfile,
        scope: &Scope,
    ) -> Result<PooledBrowser> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(WebrevError::Browser("browser pool is shut down".into()));
        }
        let identity = BrowserIdentity::new(profile, scope);
        let permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| WebrevError::Browser(format!("browser pool closed: {e}")))?;

        // Count the acquisition before any launch/close await so a
        // concurrent shutdown waits for it instead of returning while
        // a browser is still being started.
        self.checked_out.fetch_add(1, Ordering::SeqCst);
        let reused = self.idle.lock().ok().and_then(|mut idle| idle.pop());
        let entry = match reused {
            Some(entry) if entry.identity == identity => Ok(entry),
            Some(entry) => {
                Self::close_entry(entry).await;
                Self::launch(profile, scope).await
            }
            None => Self::launch(profile, scope).await,
        };
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                self.checked_out.fetch_sub(1, Ordering::SeqCst);
                self.returned.notify_waiters();
                return Err(e);
            }
        };
        if self.closed.load(Ordering::SeqCst) {
            Self::close_entry(entry).await;
            self.checked_out.fetch_sub(1, Ordering::SeqCst);
            self.returned.notify_waiters();
            return Err(WebrevError::Browser("browser pool is shut down".into()));
        }
        Ok(PooledBrowser {
            entry: Some(entry),
            idle: Arc::clone(&self.idle),
            permit: Some(permit),
            reusable: true,
            checked_out: Arc::clone(&self.checked_out),
            closing: Arc::clone(&self.closing),
            returned: Arc::clone(&self.returned),
            pool_closed: Arc::clone(&self.closed),
        })
    }

    async fn launch(profile: &BrowserProfile, scope: &Scope) -> Result<BrowserEntry> {
        let egress = ScopedEgressProxy::start(scope.clone(), profile.proxy.as_deref()).await?;
        if !profile.sandbox.enabled {
            eprintln!(
                "warning: Chromium sandbox disabled ({}); the browser renders hostile content unsandboxed",
                profile.sandbox.reason.unwrap_or("operator choice")
            );
        }
        let config = profile.to_config_with_proxy(&egress.proxy_url())?;
        let launched = tokio::time::timeout(LAUNCH_TIMEOUT, Browser::launch(config))
            .await
            .map_err(|_| {
                chromiumoxide::error::CdpError::msg(format!(
                    "chromium launch timed out after {LAUNCH_TIMEOUT:?}"
                ))
            })
            .and_then(|result| result);
        let (browser, mut handler) = match launched {
            Ok(pair) => pair,
            // Sandboxed launch failed (container without user namespaces,
            // missing setuid helper, …): retry once unsandboxed, loudly,
            // unless the operator explicitly forced the sandbox on.
            Err(first) if profile.sandbox.enabled && !profile.sandbox.explicit => {
                eprintln!(
                    "warning: sandboxed Chromium launch failed ({first}); retrying with the sandbox disabled"
                );
                let config = profile.build_config_with_sandbox(Some(&egress.proxy_url()), false)?;
                tokio::time::timeout(LAUNCH_TIMEOUT, Browser::launch(config))
                    .await
                    .map_err(|_| {
                        WebrevError::Browser(format!(
                            "launching chromium timed out after {LAUNCH_TIMEOUT:?}                              (sandboxed attempt also failed: {first})"
                        ))
                    })?
                    .map_err(|e| {
                        WebrevError::Browser(format!(
                            "launching chromium: {e} (sandboxed attempt also failed: {first})"
                        ))
                    })?
            }
            Err(e) => {
                return Err(WebrevError::Browser(format!("launching chromium: {e}")));
            }
        };
        // The handler stream must be polled for the browser to function.
        let task = tokio::spawn(async move { while handler.next().await.is_some() {} });
        Ok(BrowserEntry {
            browser,
            handler: task,
            identity: BrowserIdentity::new(profile, scope),
            egress,
        })
    }

    /// Gracefully shut the pool down: refuse new acquisitions, close
    /// every idle browser (bounded, with kill as last resort), and wait
    /// up to `SHUTDOWN_WAIT` for checked-out browsers to return.
    /// Browsers still out after the bound are closed on drop instead of
    /// returning to the idle set, so shutdown itself never hangs and no
    /// browser leaks into a later scan.
    pub async fn shutdown(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let entries: Vec<BrowserEntry> = match self.idle.lock() {
            Ok(mut idle) => std::mem::take(&mut *idle),
            Err(_) => Vec::new(),
        };
        for entry in entries {
            Self::close_entry(entry).await;
        }
        let deadline = tokio::time::Instant::now() + SHUTDOWN_WAIT;
        while self.checked_out.load(Ordering::SeqCst) + self.closing.load(Ordering::SeqCst) > 0 {
            let notified = self.returned.notified();
            tokio::pin!(notified);
            // Register before re-checking, so a return racing the check
            // cannot be missed.
            notified.as_mut().enable();
            if self.checked_out.load(Ordering::SeqCst) + self.closing.load(Ordering::SeqCst) == 0 {
                break;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                eprintln!(
                    "warning: browser pool shutdown timed out with {} browser(s) still \
                     checked out; they will be closed on drop",
                    self.checked_out.load(Ordering::SeqCst)
                );
                break;
            }
            // A browser may have been returned to idle while we waited.
            let entries: Vec<BrowserEntry> = match self.idle.lock() {
                Ok(mut idle) => std::mem::take(&mut *idle),
                Err(_) => Vec::new(),
            };
            for entry in entries {
                Self::close_entry(entry).await;
            }
        }
    }

    /// Close one browser with a bound on every step: CDP close, process
    /// wait, then kill + wait as last resort. The handler task and the
    /// scoped proxy stay alive until Chromium has exited.
    async fn close_entry(mut entry: BrowserEntry) {
        let _ = tokio::time::timeout(CLOSE_TIMEOUT, entry.browser.close()).await;
        if tokio::time::timeout(WAIT_TIMEOUT, entry.browser.wait())
            .await
            .is_err()
        {
            let _ = tokio::time::timeout(KILL_TIMEOUT, entry.browser.kill()).await;
            let _ = tokio::time::timeout(KILL_TIMEOUT, entry.browser.wait()).await;
        }
        entry.handler.abort();
    }
}

/// A browser checked out of the pool. Returned to the idle set on drop (the
/// permit is released then too, admitting the next waiter).
pub struct PooledBrowser {
    entry: Option<BrowserEntry>,
    idle: Arc<Mutex<Vec<BrowserEntry>>>,
    permit: Option<OwnedSemaphorePermit>,
    reusable: bool,
    checked_out: Arc<AtomicUsize>,
    closing: Arc<AtomicUsize>,
    returned: Arc<Notify>,
    pool_closed: Arc<AtomicBool>,
}

impl PooledBrowser {
    pub(crate) fn discard(&mut self) {
        self.reusable = false;
    }

    /// Listen for browser-level target creation (popups, workers).
    pub(crate) async fn target_created_listener(
        &self,
    ) -> Result<
        chromiumoxide::listeners::EventStream<
            chromiumoxide::cdp::browser_protocol::target::EventTargetCreated,
        >,
    > {
        let entry = self
            .entry
            .as_ref()
            .ok_or_else(|| WebrevError::Browser("pooled browser already released".into()))?;
        entry
            .browser
            .event_listener()
            .await
            .map_err(|e| WebrevError::Browser(format!("listening for targets: {e}")))
    }

    /// Close a target by id (popup/worker the policy cannot intercept).
    pub(crate) async fn close_target(
        &self,
        target_id: chromiumoxide::cdp::browser_protocol::target::TargetId,
    ) -> Result<()> {
        let entry = self
            .entry
            .as_ref()
            .ok_or_else(|| WebrevError::Browser("pooled browser already released".into()))?;
        entry
            .browser
            .execute(
                chromiumoxide::cdp::browser_protocol::target::CloseTargetParams::new(target_id),
            )
            .await
            .map(|_| ())
            .map_err(|e| WebrevError::Browser(format!("closing target: {e}")))
    }

    pub(crate) fn take_refusals(&self) -> RefusalLog {
        self.entry
            .as_ref()
            .map(|entry| entry.egress.take_refusals())
            .unwrap_or_default()
    }

    /// Open a new page/tab navigated to `url`.
    pub async fn new_page(&self, url: &str) -> Result<Page> {
        let entry = self
            .entry
            .as_ref()
            .ok_or_else(|| WebrevError::Browser("pooled browser already released".into()))?;
        let page = entry
            .browser
            .new_page(CreateTargetParams::new(url))
            .await
            .map_err(|e| WebrevError::Browser(format!("opening page: {e}")))?;
        // Answer the egress proxy's 407 challenge with the per-session
        // token on every page this pool hands out, so no caller can
        // forget it. chromiumoxide's internal auth handler responds to
        // challenges synchronously; a CDP listener of our own loses the
        // race (verified against headless Chromium), so `authenticate`
        // is the supported path. Exposure bound: the token is random
        // per browser session and only useful against the loopback
        // proxy; Chromium would also present it if an in-scope origin
        // issued its own Basic-auth challenge.
        let (user, password) = entry.egress.credentials();
        page.authenticate(chromiumoxide::auth::Credentials {
            username: user.to_owned(),
            password: password.to_owned(),
        })
        .await
        .map_err(|e| WebrevError::Browser(format!("proxy authentication setup: {e}")))?;
        Ok(page)
    }
}

impl Drop for PooledBrowser {
    fn drop(&mut self) {
        if let Some(entry) = self.entry.take() {
            let discard = !self.reusable || self.pool_closed.load(Ordering::SeqCst);
            let mut entry = Some(entry);
            if !discard {
                if let Ok(mut idle) = self.idle.lock() {
                    // Re-check under the lock: shutdown takes the idle
                    // set under the same lock, so either it sees this
                    // entry or we see the closed flag and discard.
                    if !self.pool_closed.load(Ordering::SeqCst) {
                        idle.push(entry.take().expect("entry present"));
                    }
                }
            }
            if let Some(entry) = entry {
                // Discard path: close asynchronously when a runtime is
                // available, counted in `closing` so shutdown waits
                // for the close instead of returning early. Outside a
                // runtime (drop during teardown), spawning would panic;
                // abort the handler and drop the browser synchronously
                // — chromiumoxide sets kill-on-drop on the child.
                let permit = self.permit.take();
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    self.closing.fetch_add(1, Ordering::SeqCst);
                    let closing = Arc::clone(&self.closing);
                    let returned = Arc::clone(&self.returned);
                    handle.spawn(async move {
                        BrowserPool::close_entry(entry).await;
                        drop(permit);
                        closing.fetch_sub(1, Ordering::SeqCst);
                        returned.notify_waiters();
                    });
                } else {
                    entry.handler.abort();
                    drop(entry);
                    drop(permit);
                }
            }
        }
        // Decrement last: shutdown must not observe zero while this
        // browser is neither idle nor counted as closing.
        self.checked_out.fetch_sub(1, Ordering::SeqCst);
        self.returned.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use webrev_core::OpsecConfig;

    #[test]
    fn identity_requires_same_profile_scope_upstream_and_auth() {
        let mut profile = BrowserProfile::from_opsec(&OpsecConfig::default()).expect("profile");
        let scope = Scope::new(vec!["127.0.0.1".into()], vec![]);
        let identity = BrowserIdentity::new(&profile, &scope);
        assert!(identity == BrowserIdentity::new(&profile, &scope));
        assert!(identity != BrowserIdentity::new(&profile, &Scope::default()));
        profile.proxy = Some("http://127.0.0.1:8080".to_owned());
        assert!(identity != BrowserIdentity::new(&profile, &scope));
        profile.proxy = None;
        profile.auth.bearer = Some("different-account".to_owned());
        assert!(identity != BrowserIdentity::new(&profile, &scope));
        let other = BrowserProfile::from_opsec(&OpsecConfig::default()).expect("other profile");
        assert!(identity != BrowserIdentity::new(&other, &scope));
    }

    #[tokio::test]
    #[ignore = "requires a local Chromium/Chrome installation"]
    async fn browser_reuses_only_compatible_scope_and_profile() {
        let pool = BrowserPool::new(1);
        let profile = BrowserProfile::from_opsec(&OpsecConfig::default()).expect("profile");
        let scope = Scope::new(vec!["127.0.0.1".into()], vec![]);
        let first = pool
            .acquire_with_scope(&profile, &scope)
            .await
            .expect("first");
        let first_address = first
            .entry
            .as_ref()
            .expect("entry")
            .browser
            .websocket_address()
            .clone();
        drop(first);
        let reused = pool
            .acquire_with_scope(&profile, &scope)
            .await
            .expect("reuse");
        assert_eq!(
            reused
                .entry
                .as_ref()
                .expect("entry")
                .browser
                .websocket_address(),
            &first_address
        );
        drop(reused);
        let changed = pool
            .acquire_with_scope(&profile, &Scope::default())
            .await
            .expect("new scope");
        assert_ne!(
            changed
                .entry
                .as_ref()
                .expect("entry")
                .browser
                .websocket_address(),
            &first_address
        );
        let changed_address = changed
            .entry
            .as_ref()
            .expect("entry")
            .browser
            .websocket_address()
            .clone();
        drop(changed);
        let other = BrowserProfile::from_opsec(&OpsecConfig::default()).expect("other profile");
        let isolated = pool
            .acquire_with_scope(&other, &Scope::default())
            .await
            .expect("other identity");
        assert_ne!(
            isolated
                .entry
                .as_ref()
                .expect("entry")
                .browser
                .websocket_address(),
            &changed_address
        );
        drop(isolated);
        pool.shutdown().await;
    }
}
