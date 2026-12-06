use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use thiserror::Error;
use tokio::sync::OnceCell;

pub use crate::origin::validate_url_ip_literal;
use crate::origin::{IpClass, SsrfPolicy, classify_ip};

pub const DEFAULT_DNS_CACHE_TTL_SECS: u64 = 30;
pub const MAX_DNS_CACHE_TTL_SECS: u64 = 30;
pub const DEFAULT_DNS_CACHE_ENTRIES: usize = 512;
pub const MAX_DNS_CACHE_ENTRIES: usize = 512;
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Error)]
pub enum DnsResolveError {
    #[error("DNS resolution for '{host}' returned cloud metadata IP {ip}")]
    BlockedCloudMetadata { host: String, ip: IpAddr },

    #[error("DNS resolution for '{host}' returned private or local IP {ip}")]
    BlockedPrivateIp { host: String, ip: IpAddr },

    #[error("DNS lookup failed for '{host}': {source}")]
    LookupFailed {
        host: String,
        #[source]
        source: std::io::Error,
    },

    #[error("DNS lookup for '{host}' returned no addresses")]
    EmptyResolution { host: String },
}

#[derive(Debug, Clone)]
enum CachedDnsErr {
    BlockedCloudMetadata {
        host: String,
        ip: IpAddr,
    },
    BlockedPrivateIp {
        host: String,
        ip: IpAddr,
    },
    LookupFailed {
        host: String,
        kind: std::io::ErrorKind,
        message: String,
    },
    EmptyResolution {
        host: String,
    },
}

impl CachedDnsErr {
    fn from_resolve_err(err: DnsResolveError) -> Self {
        match err {
            DnsResolveError::BlockedCloudMetadata { host, ip } => {
                Self::BlockedCloudMetadata { host, ip }
            }
            DnsResolveError::BlockedPrivateIp { host, ip } => Self::BlockedPrivateIp { host, ip },
            DnsResolveError::LookupFailed { host, source } => Self::LookupFailed {
                host,
                kind: source.kind(),
                message: source.to_string(),
            },
            DnsResolveError::EmptyResolution { host } => Self::EmptyResolution { host },
        }
    }

    fn to_resolve_err(&self) -> DnsResolveError {
        match self {
            Self::BlockedCloudMetadata { host, ip } => DnsResolveError::BlockedCloudMetadata {
                host: host.clone(),
                ip: *ip,
            },
            Self::BlockedPrivateIp { host, ip } => DnsResolveError::BlockedPrivateIp {
                host: host.clone(),
                ip: *ip,
            },
            Self::LookupFailed {
                host,
                kind,
                message,
            } => DnsResolveError::LookupFailed {
                host: host.clone(),
                source: std::io::Error::new(*kind, message.clone()),
            },
            Self::EmptyResolution { host } => {
                DnsResolveError::EmptyResolution { host: host.clone() }
            }
        }
    }
}

type SingleflightCell = Arc<OnceCell<Result<Arc<[SocketAddr]>, CachedDnsErr>>>;

#[derive(Debug, Clone)]
struct CacheEntry {
    addrs: Arc<[SocketAddr]>,
    expires_at: Instant,
}

struct SharedAddrsIter {
    addrs: Arc<[SocketAddr]>,
    idx: usize,
}

impl Iterator for SharedAddrsIter {
    type Item = SocketAddr;

    fn next(&mut self) -> Option<Self::Item> {
        let item = self.addrs.get(self.idx).copied()?;
        self.idx = self.idx.saturating_add(1);
        Some(item)
    }
}

#[derive(Debug, Clone)]
pub struct PinningDnsResolver {
    policy: SsrfPolicy,
    ttl: Duration,
    max_entries: usize,
    cache: Arc<DashMap<String, CacheEntry>>,
    in_flight: Arc<DashMap<String, SingleflightCell>>,
}

impl PinningDnsResolver {
    pub fn new(policy: SsrfPolicy) -> Self {
        Self::with_limits(
            policy,
            Duration::from_secs(DEFAULT_DNS_CACHE_TTL_SECS),
            DEFAULT_DNS_CACHE_ENTRIES,
        )
    }

    pub fn with_limits(policy: SsrfPolicy, ttl: Duration, max_entries: usize) -> Self {
        let clamped_ttl = ttl.min(Duration::from_secs(MAX_DNS_CACHE_TTL_SECS));
        let clamped_entries = max_entries.clamp(1, MAX_DNS_CACHE_ENTRIES);
        Self {
            policy,
            ttl: clamped_ttl,
            max_entries: clamped_entries,
            cache: Arc::new(DashMap::new()),
            in_flight: Arc::new(DashMap::new()),
        }
    }

    pub const fn policy(&self) -> SsrfPolicy {
        self.policy
    }

    pub fn clear_cache(&self) {
        self.cache.clear();
    }

    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }

    fn validate_ip(&self, host: &str, ip: IpAddr) -> Result<(), DnsResolveError> {
        let class = classify_ip(ip);
        if !self.policy.allows_ip(class, false) {
            return match class {
                IpClass::CloudMetadata => Err(DnsResolveError::BlockedCloudMetadata {
                    host: host.to_string(),
                    ip,
                }),
                IpClass::PrivateOrLocal | IpClass::Public => {
                    Err(DnsResolveError::BlockedPrivateIp {
                        host: host.to_string(),
                        ip,
                    })
                }
            };
        }
        Ok(())
    }

    fn insert_cache(&self, key: String, addrs: Arc<[SocketAddr]>) {
        if self.ttl.is_zero() {
            return;
        }
        let now = Instant::now();
        let Some(expires_at) = now.checked_add(self.ttl) else {
            return;
        };
        if self.cache.contains_key(&key) {
            self.cache.insert(key, CacheEntry { addrs, expires_at });
            return;
        }
        if self.cache.len() >= self.max_entries {
            self.cache.retain(|_, entry| now < entry.expires_at);
        }
        while self.cache.len() >= self.max_entries {
            let victim = self
                .cache
                .iter()
                .min_by_key(|entry| entry.value().expires_at)
                .map(|entry| entry.key().clone());
            let Some(oldest_key) = victim else {
                break;
            };
            self.cache.remove(&oldest_key);
        }
        self.cache.insert(key, CacheEntry { addrs, expires_at });
    }

    pub(crate) async fn resolve_shared(
        &self,
        host: &str,
    ) -> Result<Arc<[SocketAddr]>, DnsResolveError> {
        let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            self.validate_ip(trimmed, ip)?;
            let single: Arc<[SocketAddr]> = vec![SocketAddr::new(ip, 0)].into();
            return Ok(single);
        }

        let cache_key = trimmed.trim_end_matches('.').to_ascii_lowercase();
        let now = Instant::now();
        if let Some(entry) = self.cache.get(&cache_key) {
            if now < entry.expires_at {
                return Ok(Arc::clone(&entry.addrs));
            }
            drop(entry);
            self.cache
                .remove_if(&cache_key, |_, existing| now >= existing.expires_at);
        }

        let cell = self
            .in_flight
            .entry(cache_key.clone())
            .or_insert_with(|| Arc::new(OnceCell::new()))
            .clone();

        struct InFlightGuard<'a> {
            map: &'a DashMap<String, SingleflightCell>,
            key: String,
            cell: SingleflightCell,
        }
        impl Drop for InFlightGuard<'_> {
            fn drop(&mut self) {
                self.map
                    .remove_if(&self.key, |_, existing| Arc::ptr_eq(existing, &self.cell));
            }
        }

        let res = cell
            .get_or_init(|| async {
                let _guard = InFlightGuard {
                    map: &self.in_flight,
                    key: cache_key.clone(),
                    cell: Arc::clone(&cell),
                };
                let resolved = tokio::time::timeout(
                    DNS_LOOKUP_TIMEOUT,
                    tokio::net::lookup_host((cache_key.as_str(), 0u16)),
                )
                .await
                .map_err(|_| CachedDnsErr::LookupFailed {
                    host: cache_key.clone(),
                    kind: std::io::ErrorKind::TimedOut,
                    message: String::from("DNS lookup timed out"),
                })?
                .map_err(|source| CachedDnsErr::LookupFailed {
                    host: cache_key.clone(),
                    kind: source.kind(),
                    message: source.to_string(),
                })?;

                let mut validated = Vec::new();
                for addr in resolved {
                    let ip = addr.ip();
                    if let Err(err) = self.validate_ip(&cache_key, ip) {
                        return Err(CachedDnsErr::from_resolve_err(err));
                    }
                    let sock = SocketAddr::new(ip, 0);
                    if !validated.contains(&sock) {
                        validated.push(sock);
                    }
                }
                if validated.is_empty() {
                    return Err(CachedDnsErr::EmptyResolution {
                        host: cache_key.clone(),
                    });
                }
                let shared: Arc<[SocketAddr]> = validated.into();
                self.insert_cache(cache_key.clone(), Arc::clone(&shared));
                Ok(shared)
            })
            .await;

        match res {
            Ok(addrs) => Ok(Arc::clone(addrs)),
            Err(err) => Err(err.to_resolve_err()),
        }
    }

    pub async fn resolve_and_validate(
        &self,
        host: &str,
    ) -> Result<Vec<SocketAddr>, DnsResolveError> {
        let shared = self.resolve_shared(host).await?;
        Ok(shared.to_vec())
    }
}

impl Resolve for PinningDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let resolver = self.clone();
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs = resolver.resolve_shared(&host).await?;
            let iter: Addrs = Box::new(SharedAddrsIter { addrs, idx: 0 });
            Ok(iter)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolver_blocks_private_and_imds_literals() {
        let strict = PinningDnsResolver::new(SsrfPolicy::StrictPublicOnly);
        let imds_err = strict.resolve_and_validate("169.254.169.254").await;
        assert!(matches!(
            imds_err,
            Err(DnsResolveError::BlockedCloudMetadata { .. })
        ));

        let loopback_err = strict.resolve_and_validate("127.0.0.1").await;
        assert!(matches!(
            loopback_err,
            Err(DnsResolveError::BlockedPrivateIp { .. })
        ));

        let permissive = PinningDnsResolver::new(SsrfPolicy::AllowPrivateOrigin {
            allow_private_redirects: false,
        });
        assert!(permissive.resolve_and_validate("127.0.0.1").await.is_ok());
        assert!(matches!(
            permissive.resolve_and_validate("169.254.169.254").await,
            Err(DnsResolveError::BlockedCloudMetadata { .. })
        ));
    }

    #[test]
    fn cache_bounds_and_refresh_are_enforced() {
        let resolver = PinningDnsResolver::with_limits(
            SsrfPolicy::StrictPublicOnly,
            Duration::from_secs(120),
            1024,
        );
        assert_eq!(resolver.ttl, Duration::from_secs(MAX_DNS_CACHE_TTL_SECS));
        assert_eq!(resolver.max_entries, MAX_DNS_CACHE_ENTRIES);

        let tiny = PinningDnsResolver::with_limits(
            SsrfPolicy::StrictPublicOnly,
            Duration::from_secs(10),
            3,
        );
        for i in 0..10u8 {
            let addrs: Arc<[SocketAddr]> = vec![SocketAddr::from(([1, 1, 1, i.max(1)], 0))].into();
            tiny.insert_cache(format!("h{i}.example"), addrs);
        }
        assert!(tiny.cache_len() <= 3);

        let refresh_addrs: Arc<[SocketAddr]> = vec![SocketAddr::from(([8, 8, 8, 8], 0))].into();
        tiny.insert_cache(String::from("h9.example"), refresh_addrs);
        assert!(tiny.cache_len() <= 3);
    }

    #[tokio::test]
    async fn singleflight_coalesces_concurrent_localhost_lookups_and_dedups_ips()
    -> Result<(), Box<dyn std::error::Error>> {
        let resolver = PinningDnsResolver::new(SsrfPolicy::AllowPrivateOrigin {
            allow_private_redirects: false,
        });
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let r = resolver.clone();
            tasks.push(tokio::spawn(async move {
                r.resolve_and_validate("localhost").await
            }));
        }
        for task in tasks {
            let addrs = task.await??;
            assert!(!addrs.is_empty());
            let mut seen = std::collections::HashSet::new();
            for addr in &addrs {
                assert!(seen.insert(*addr));
            }
        }
        assert_eq!(resolver.cache_len(), 1);
        assert!(resolver.in_flight.is_empty());
        Ok(())
    }
}
