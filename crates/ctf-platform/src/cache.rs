use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{ChallengeId, SolveAttribution};
use std::collections::HashMap;
use std::future::Future;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, RwLock};

#[derive(Debug, Clone)]
pub enum AttributionFetchOutcome {
    Fresh {
        entries: HashMap<ChallengeId, SolveAttribution>,
        etag: Option<String>,
    },
    NotModified {
        etag: Option<String>,
    },
}

#[derive(Debug, Default)]
struct CacheInner {
    entries: HashMap<ChallengeId, SolveAttribution>,
    etag: Option<String>,
    updated_at: Option<Instant>,
    populated: bool,
}

pub struct AttributionCache {
    ttl: Duration,
    state: RwLock<CacheInner>,
    refresh_gate: Mutex<()>,
}

impl AttributionCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            state: RwLock::new(CacheInner::default()),
            refresh_gate: Mutex::new(()),
        }
    }

    pub fn with_default_ttl() -> Self {
        Self::new(Duration::from_secs(300))
    }

    pub async fn get_or_refresh<F, Fut>(
        &self,
        challenge_ids: &[ChallengeId],
        fetcher: F,
    ) -> CtfResult<HashMap<ChallengeId, SolveAttribution>>
    where
        F: FnOnce(Option<String>) -> Fut,
        Fut: Future<Output = CtfResult<AttributionFetchOutcome>>,
    {
        if let Some(snapshot) = self.read_if_fresh(challenge_ids).await {
            return Ok(snapshot);
        }

        let _guard = self.refresh_gate.lock().await;

        if let Some(snapshot) = self.read_if_fresh(challenge_ids).await {
            return Ok(snapshot);
        }

        let current_etag = {
            let guard = self.state.read().await;
            guard.etag.clone()
        };

        match fetcher(current_etag).await {
            Ok(AttributionFetchOutcome::Fresh { entries, etag }) => {
                let mut guard = self.state.write().await;
                guard.entries = entries;
                guard.etag = etag;
                guard.updated_at = Some(Instant::now());
                guard.populated = true;
                Ok(filter_entries(&guard.entries, challenge_ids))
            }
            Ok(AttributionFetchOutcome::NotModified { etag }) => {
                let mut guard = self.state.write().await;
                if etag.is_some() {
                    guard.etag = etag;
                }
                guard.updated_at = Some(Instant::now());
                Ok(filter_entries(&guard.entries, challenge_ids))
            }
            Err(err) => {
                if matches!(err, CtfError::Auth { .. }) {
                    return Err(err);
                }
                let guard = self.state.read().await;
                if guard.populated {
                    Ok(filter_entries(&guard.entries, challenge_ids))
                } else {
                    Err(err)
                }
            }
        }
    }

    pub async fn invalidate(&self) {
        let mut guard = self.state.write().await;
        guard.updated_at = None;
        guard.etag = None;
    }

    pub async fn mark_solved_and_invalidate(
        &self,
        challenge_id: ChallengeId,
        solver_name: Option<String>,
        solved_at_unix: Option<i64>,
    ) {
        let mut guard = self.state.write().await;
        let entry = guard
            .entries
            .entry(challenge_id)
            .or_insert_with(SolveAttribution::default);
        entry.by_me = true;
        entry.by_team = true;
        if let Some(name) = solver_name
            && !name.is_empty()
            && !entry.solver_names.contains(&name)
        {
            entry.solver_names.push(name);
        }
        if entry.solved_at_unix.is_none() {
            entry.solved_at_unix = solved_at_unix;
        }
        guard.updated_at = None;
        guard.etag = None;
    }

    pub async fn current_etag(&self) -> Option<String> {
        let guard = self.state.read().await;
        guard.etag.clone()
    }

    pub async fn cached_len(&self) -> usize {
        let guard = self.state.read().await;
        guard.entries.len()
    }

    async fn read_if_fresh(
        &self,
        challenge_ids: &[ChallengeId],
    ) -> Option<HashMap<ChallengeId, SolveAttribution>> {
        let guard = self.state.read().await;
        let updated = guard.updated_at?;
        if guard.populated && updated.elapsed() < self.ttl {
            Some(filter_entries(&guard.entries, challenge_ids))
        } else {
            None
        }
    }
}

fn filter_entries(
    entries: &HashMap<ChallengeId, SolveAttribution>,
    wanted: &[ChallengeId],
) -> HashMap<ChallengeId, SolveAttribution> {
    if wanted.is_empty() {
        return entries.clone();
    }
    let mut out = HashMap::new();
    for cid in wanted {
        if let Some(attr) = entries.get(cid) {
            out.insert(cid.clone(), attr.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctf_core::error::CtfError;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[tokio::test]
    async fn preserves_valid_cache_on_error_and_handles_etag_304() -> CtfResult<()> {
        let cache = AttributionCache::new(Duration::from_millis(10));
        let cid = ChallengeId::from("10");

        let first = cache
            .get_or_refresh(std::slice::from_ref(&cid), |etag| async move {
                assert!(etag.is_none());
                let mut entries = HashMap::new();
                entries.insert(
                    ChallengeId::from("10"),
                    SolveAttribution {
                        by_me: true,
                        by_team: true,
                        solver_names: vec![String::from("alice")],
                        first_blood: true,
                        solved_at_unix: Some(1_700_000_000),
                        progress: None,
                    },
                );
                Ok(AttributionFetchOutcome::Fresh {
                    entries,
                    etag: Some(String::from("\"v1\"")),
                })
            })
            .await?;
        assert_eq!(first.len(), 1);
        assert_eq!(cache.current_etag().await.as_deref(), Some("\"v1\""));

        tokio::time::sleep(Duration::from_millis(20)).await;

        let on_err = cache
            .get_or_refresh(std::slice::from_ref(&cid), |etag| async move {
                assert_eq!(etag.as_deref(), Some("\"v1\""));
                Err(CtfError::network("transient timeout", None, true))
            })
            .await?;
        assert_eq!(on_err.len(), 1);
        assert_eq!(cache.cached_len().await, 1);

        let on_304 = cache
            .get_or_refresh(std::slice::from_ref(&cid), |etag| async move {
                assert_eq!(etag.as_deref(), Some("\"v1\""));
                Ok(AttributionFetchOutcome::NotModified {
                    etag: Some(String::from("\"v1\"")),
                })
            })
            .await?;
        assert_eq!(on_304.len(), 1);
        assert!(on_304.get(&cid).is_some_and(|a| a.first_blood));

        cache
            .mark_solved_and_invalidate(ChallengeId::from("20"), Some(String::from("bob")), None)
            .await;
        assert!(cache.current_etag().await.is_none());
        assert_eq!(cache.cached_len().await, 2);
        Ok(())
    }

    #[tokio::test]
    async fn single_flight_deduplicates_concurrent_refreshes() -> CtfResult<()> {
        let cache = Arc::new(AttributionCache::new(Duration::from_secs(60)));
        let calls = Arc::new(AtomicUsize::new(0));
        let cid = ChallengeId::from("1");

        let mut handles = Vec::new();
        for _ in 0..8 {
            let cache_c = Arc::clone(&cache);
            let calls_c = Arc::clone(&calls);
            let cid_c = cid.clone();
            handles.push(tokio::spawn(async move {
                cache_c
                    .get_or_refresh(std::slice::from_ref(&cid_c), |_| async move {
                        calls_c.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        let mut map = HashMap::new();
                        map.insert(
                            ChallengeId::from("1"),
                            SolveAttribution {
                                by_me: true,
                                by_team: true,
                                solver_names: vec![String::from("me")],
                                first_blood: false,
                                solved_at_unix: None,
                                progress: None,
                            },
                        );
                        Ok(AttributionFetchOutcome::Fresh {
                            entries: map,
                            etag: None,
                        })
                    })
                    .await
            }));
        }

        for handle in handles {
            let res = handle
                .await
                .map_err(|e| CtfError::internal(e.to_string()))??;
            assert!(res.contains_key(&cid));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[tokio::test]
    async fn clears_stale_etag_propagates_auth_error_and_does_not_prepopulate_on_mark_solved()
    -> CtfResult<()> {
        let cache = AttributionCache::new(Duration::from_millis(5));
        let cid = ChallengeId::from("10");

        cache
            .mark_solved_and_invalidate(cid.clone(), Some(String::from("alice")), None)
            .await;
        let pre_load_err = cache
            .get_or_refresh(std::slice::from_ref(&cid), |_| async {
                Err(CtfError::network("initial fetch failed", None, true))
            })
            .await;
        assert!(pre_load_err.is_err());

        let _ = cache
            .get_or_refresh(std::slice::from_ref(&cid), |_| async {
                Ok(AttributionFetchOutcome::Fresh {
                    entries: HashMap::new(),
                    etag: Some(String::from("\"v1\"")),
                })
            })
            .await?;
        assert_eq!(cache.current_etag().await.as_deref(), Some("\"v1\""));

        tokio::time::sleep(Duration::from_millis(10)).await;
        let _ = cache
            .get_or_refresh(std::slice::from_ref(&cid), |_| async {
                Ok(AttributionFetchOutcome::Fresh {
                    entries: HashMap::new(),
                    etag: None,
                })
            })
            .await?;
        assert_eq!(cache.current_etag().await, None);

        tokio::time::sleep(Duration::from_millis(10)).await;
        let auth_err = cache
            .get_or_refresh(std::slice::from_ref(&cid), |_| async {
                Err(CtfError::auth("session expired"))
            })
            .await;
        assert!(matches!(auth_err, Err(CtfError::Auth { .. })));
        Ok(())
    }
}
