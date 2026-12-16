//! Per-client DNS pinning to prevent rebinding between scope validation and
//! connection establishment, including hosts reached through HTTP redirects.
//!
//! The first validated answer set for a host is pinned and reused for
//! [`CACHE_TTL`], so concurrent requests cannot observe different answers
//! mid-scan; after the TTL the host is re-resolved and the fresh answers go
//! through the same scope filter before any connection uses them, so the
//! "validated IP = connected IP" guarantee holds on every resolution, not
//! only the first. Resolution itself is time-bounded, and the lock is
//! per-host: one slow lookup never serializes unrelated hosts.
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use webrev_core::Scope;

/// How long a validated answer set stays pinned before re-resolution.
const CACHE_TTL: Duration = Duration::from_secs(60);
/// Hard bound on one system-resolver lookup.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);
/// Hard bound on retained host slots. Beyond it, expired/empty slots
/// are evicted and new hosts resolve through an ephemeral slot
/// (still scope-filtered on every lookup) instead of growing the map
/// for the life of the resolver.
const MAX_CACHE_ENTRIES: usize = 4096;

fn filter_scope_addresses(
    scope: &Scope,
    hostname: &str,
    addresses: impl IntoIterator<Item = SocketAddr>,
    trusted_proxy: bool,
) -> Vec<SocketAddr> {
    addresses
        .into_iter()
        .filter(|address| trusted_proxy || scope.allows_resolved_ip(hostname, address.ip()))
        .collect()
}

/// The raw lookup, injectable so cache/lock/timeout behaviour is testable
/// without live DNS.
type LookupFn = Arc<
    dyn Fn(String) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>>
        + Send
        + Sync,
>;

fn system_lookup() -> LookupFn {
    Arc::new(|host: String| {
        Box::pin(async move {
            tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map(Iterator::collect)
        })
    })
}

#[derive(Clone)]
struct CachedAnswers {
    addresses: Vec<SocketAddr>,
    resolved_at: Instant,
}

impl CachedAnswers {
    fn is_fresh(&self, ttl: Duration) -> bool {
        self.resolved_at.elapsed() < ttl
    }
}

/// One cache slot per host. The outer map lock is held only to clone the
/// slot handle; the slot lock serializes resolutions of *that* host (so
/// concurrent requests share one validated answer set) while other hosts
/// resolve in parallel.
type HostSlot = Arc<Mutex<Option<CachedAnswers>>>;

pub(crate) struct PinnedDnsResolver {
    entries: Arc<Mutex<HashMap<String, HostSlot>>>,
    scope: Scope,
    trusted_proxy_hosts: HashSet<String>,
    ttl: Duration,
    lookup_timeout: Duration,
    max_entries: usize,
    lookup: LookupFn,
}

impl PinnedDnsResolver {
    fn new(scope: Scope, trusted_proxy_hosts: HashSet<String>) -> Self {
        Self {
            entries: Arc::default(),
            scope,
            trusted_proxy_hosts,
            ttl: CACHE_TTL,
            lookup_timeout: LOOKUP_TIMEOUT,
            max_entries: MAX_CACHE_ENTRIES,
            lookup: system_lookup(),
        }
    }
}

impl Resolve for PinnedDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = Scope::host_of(&format!("https://{}/", name.as_str()))
            .unwrap_or_else(|| name.as_str().trim_end_matches('.').to_ascii_lowercase());
        let entries = Arc::clone(&self.entries);
        let scope = self.scope.clone();
        let trusted_proxy = self.trusted_proxy_hosts.contains(&host);
        let ttl = self.ttl;
        let lookup_timeout = self.lookup_timeout;
        let max_entries = self.max_entries;
        let lookup = Arc::clone(&self.lookup);
        Box::pin(async move {
            let slot = {
                let mut entries = entries.lock().await;
                if let Some(slot) = entries.get(&host) {
                    Arc::clone(slot)
                } else {
                    if entries.len() >= max_entries {
                        // Evict only slots nobody is resolving through
                        // and whose answers are absent or expired, so
                        // pinning for live hosts is never weakened.
                        entries.retain(|_, slot| {
                            slot.try_lock().map_or(true, |cached| {
                                cached.as_ref().is_some_and(|hit| hit.is_fresh(ttl))
                            })
                        });
                    }
                    if entries.len() >= max_entries {
                        Arc::new(Mutex::new(None))
                    } else {
                        Arc::clone(
                            entries
                                .entry(host.clone())
                                .or_insert_with(|| Arc::new(Mutex::new(None))),
                        )
                    }
                }
            };
            // Per-host lock: held across the lookup so concurrent requests
            // for this host cannot observe different DNS answers, but no
            // other host waits behind it.
            let mut cached = slot.lock().await;
            if let Some(hit) = cached.as_ref().filter(|hit| hit.is_fresh(ttl)) {
                let addrs: Addrs = Box::new(hit.addresses.clone().into_iter());
                return Ok(addrs);
            }
            let resolved = tokio::time::timeout(lookup_timeout, lookup(host.clone()))
                .await
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("DNS lookup for {host} timed out"),
                    )
                })??;
            let resolved = filter_scope_addresses(&scope, &host, resolved, trusted_proxy);
            if resolved.is_empty() {
                // Not cached: a later request may re-resolve (and the
                // refusal is re-evaluated against the scope then).
                *cached = None;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("DNS addresses for {host} are outside the configured scope"),
                )
                .into());
            }
            *cached = Some(CachedAnswers {
                addresses: resolved.clone(),
                resolved_at: Instant::now(),
            });
            let addrs: Addrs = Box::new(resolved.into_iter());
            Ok(addrs)
        })
    }
}

pub(crate) fn pinned_resolver(scope: Scope, proxy: Option<&str>) -> Arc<dyn Resolve> {
    let trusted_proxy_hosts = proxy
        .and_then(|proxy| reqwest::Url::parse(proxy).ok())
        .and_then(|url| Scope::canonical_host(&url))
        .into_iter()
        .collect();
    Arc::new(PinnedDnsResolver::new(scope, trusted_proxy_hosts))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn resolver_with(scope: Scope, lookup: LookupFn) -> PinnedDnsResolver {
        PinnedDnsResolver {
            lookup,
            ..PinnedDnsResolver::new(scope, HashSet::new())
        }
    }

    fn counting_lookup(calls: Arc<AtomicUsize>, answers: Vec<SocketAddr>) -> LookupFn {
        Arc::new(move |_host: String| {
            let calls = Arc::clone(&calls);
            let answers = answers.clone();
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(answers)
            })
        })
    }

    #[tokio::test]
    async fn pins_all_localhost_answers_for_lifetime_of_resolver() {
        let resolver =
            PinnedDnsResolver::new(Scope::new(vec!["localhost".into()], vec![]), HashSet::new());
        let name = Name::from_str("localhost").unwrap();
        let first: Vec<_> = resolver.resolve(name).await.unwrap().collect();
        let name = Name::from_str("LOCALHOST").unwrap();
        let second: Vec<_> = resolver.resolve(name).await.unwrap().collect();
        assert_ne!(first, [] as [std::net::SocketAddr; 0]);
        assert_eq!(first, second);
        assert!(first.iter().all(|addr| addr.port() == 0));
    }

    #[tokio::test]
    async fn fresh_cache_is_reused_and_expired_cache_is_revalidated() {
        let calls = Arc::new(AtomicUsize::new(0));
        let scope = Scope::new(vec!["192.0.2.0/24".into()], vec![]);
        let mut resolver = resolver_with(
            scope,
            counting_lookup(Arc::clone(&calls), vec!["192.0.2.11:0".parse().unwrap()]),
        );
        resolver.ttl = Duration::from_millis(300);
        let name = || Name::from_str("api.example.test").unwrap();
        let first: Vec<_> = resolver.resolve(name()).await.unwrap().collect();
        let second: Vec<_> = resolver.resolve(name()).await.unwrap().collect();
        assert_eq!(first, second);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "fresh entry must be reused"
        );
        tokio::time::sleep(Duration::from_millis(450)).await;
        let third: Vec<_> = resolver.resolve(name()).await.unwrap().collect();
        assert_eq!(third, first);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "expired entry must be re-resolved and re-filtered"
        );
    }

    #[tokio::test]
    async fn out_of_scope_answers_are_refused_and_not_cached() {
        let calls = Arc::new(AtomicUsize::new(0));
        let scope = Scope::new(vec!["192.0.2.0/24".into()], vec![]);
        let resolver = resolver_with(
            scope,
            counting_lookup(Arc::clone(&calls), vec!["198.51.100.9:0".parse().unwrap()]),
        );
        for _ in 0..2 {
            let err = resolver
                .resolve(Name::from_str("api.example.test").unwrap())
                .await
                .err()
                .expect("out-of-scope answer must be refused");
            assert!(err.to_string().contains("outside the configured scope"));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2, "refusals are not cached");
    }

    #[tokio::test]
    async fn slow_host_does_not_block_other_hosts() {
        let scope = Scope::new(vec!["192.0.2.0/24".into()], vec![]);
        let lookup: LookupFn = Arc::new(|host: String| {
            Box::pin(async move {
                if host.starts_with("slow") {
                    tokio::time::sleep(Duration::from_millis(1000)).await;
                }
                Ok(vec!["192.0.2.11:0".parse().unwrap()])
            })
        });
        let resolver = Arc::new(resolver_with(scope, lookup));
        let slow = {
            let resolver = Arc::clone(&resolver);
            tokio::spawn(async move {
                resolver
                    .resolve(Name::from_str("slow.example.test").unwrap())
                    .await
                    .map(std::iter::Iterator::count)
            })
        };
        // Give the slow lookup a head start so it holds its slot first.
        tokio::time::sleep(Duration::from_millis(30)).await;
        let fast = tokio::time::timeout(
            Duration::from_millis(400),
            resolver.resolve(Name::from_str("fast.example.test").unwrap()),
        )
        .await
        .expect("fast host must not wait behind the slow host's lock")
        .unwrap();
        assert_eq!(fast.count(), 1);
        assert_eq!(slow.await.unwrap().unwrap(), 1);
    }

    #[tokio::test]
    async fn lookup_is_time_bounded() {
        let scope = Scope::new(vec!["192.0.2.0/24".into()], vec![]);
        let lookup: LookupFn = Arc::new(|_host: String| {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok(vec!["192.0.2.11:0".parse().unwrap()])
            })
        });
        let mut resolver = resolver_with(scope, lookup);
        resolver.lookup_timeout = Duration::from_millis(30);
        let err = tokio::time::timeout(
            Duration::from_secs(2),
            resolver.resolve(Name::from_str("api.example.test").unwrap()),
        )
        .await
        .expect("lookup timeout must fire")
        .err()
        .expect("timed-out lookup is an error");
        assert!(err.to_string().contains("timed out"), "{err}");
    }

    #[tokio::test]
    async fn cache_entries_are_bounded() {
        let scope = Scope::new(vec!["192.0.2.0/24".into()], vec![]);
        let mut resolver = resolver_with(
            scope,
            counting_lookup(
                Arc::new(AtomicUsize::new(0)),
                vec!["192.0.2.11:0".parse().unwrap()],
            ),
        );
        resolver.max_entries = 2;
        for host in ["a.example.test", "b.example.test", "c.example.test"] {
            let addrs = resolver
                .resolve(Name::from_str(host).unwrap())
                .await
                .unwrap();
            assert_eq!(addrs.count(), 1);
        }
        assert!(resolver.entries.lock().await.len() <= 2);
    }

    #[test]
    fn cidr_scope_filters_dns_answers_before_connector_sees_them() {
        let scope = Scope::new(vec!["192.0.2.0/24".into()], vec![]);
        let candidates = [
            "192.0.2.11:0".parse().unwrap(),
            "198.51.100.9:0".parse().unwrap(),
        ];
        let filtered = filter_scope_addresses(&scope, "api.outside.test", candidates, false);
        assert_eq!(filtered, ["192.0.2.11:0".parse().unwrap()]);
    }

    #[test]
    fn excluded_cidr_filters_addresses_of_an_in_scope_hostname() {
        let scope = Scope::new(
            vec!["app.example.test".into()],
            vec!["192.0.2.128/25".into()],
        );
        let candidates = [
            "192.0.2.11:0".parse().unwrap(),
            "192.0.2.200:0".parse().unwrap(),
        ];
        let filtered = filter_scope_addresses(&scope, "app.example.test", candidates, false);
        assert_eq!(filtered, ["192.0.2.11:0".parse().unwrap()]);
    }
}
