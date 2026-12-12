//! the in-service enrichment registry. holds the compiled-in enrichers, runs
//! them off the tick path, and caches results per target so a repeat lookup is
//! free. out-of-process plugins will later register here through a proxy that
//! implements the same [`Enricher`] trait, so this code will not need to know
//! whether an enricher is built in or a plugin.

use hashlink::LinkedHashMap;
use iris_core::{Annotation, EnrichTarget, Enricher, TargetKind};
use std::collections::hash_map::RandomState;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// annotations for an endpoint or app change rarely, so a generous TTL keeps
/// repeat lookups (a drawer reopened, the same host seen again) off the enrichers
const TTL: Duration = Duration::from_secs(3600);

/// cap the cache so a long-running engine on a host that talks to many distinct
/// endpoints does not accumulate one entry per remote ever seen; annotations are
/// cheap to recompute, so bounding memory beats unbounded retention
const MAX_CACHE: usize = 4096;
// A long pause can expire the whole cache. Bound cleanup under the lock;
// lookups already ignore stale entries that have not yet been removed.
const EXPIRY_BATCH: usize = 8;

struct Cached {
    annotations: Vec<Annotation>,
    at: Instant,
}

// Entries are ordered by resolution time, not by reads. Replacing a key
// moves it to the back, so all expired entries form one prefix.
type Cache = LinkedHashMap<EnrichTarget, Cached, RandomState>;

fn store(cache: &mut Cache, target: EnrichTarget, annotations: Vec<Annotation>, now: Instant) {
    for _ in 0..EXPIRY_BATCH {
        if cache.front().is_none_or(|(_, c)| now.duration_since(c.at) < TTL) {
            break;
        }
        cache.pop_front();
    }
    cache.insert(target, Cached { annotations, at: now });
    if cache.len() > MAX_CACHE {
        cache.pop_front();
    }
}

pub struct EnrichmentRegistry {
    enrichers: Vec<Box<dyn Enricher>>,
    cache: Mutex<Cache>,
}

impl EnrichmentRegistry {
    pub fn new() -> Self {
        EnrichmentRegistry {
            enrichers: Vec::new(),
            cache: Mutex::new(Cache::with_hasher(RandomState::new())),
        }
    }

    pub fn register(&mut self, enricher: Box<dyn Enricher>) {
        tracing::info!(enricher = enricher.id(), "enricher registered");
        self.enrichers.push(enricher);
    }

    /// return already-cached annotations for these targets, skipping any that are
    /// missing or stale. used by the UI's GetEnrichment (never blocks on work).
    pub fn cached_for(&self, targets: &[EnrichTarget]) -> Vec<(EnrichTarget, Vec<Annotation>)> {
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        targets
            .iter()
            .filter_map(|t| {
                cache
                    .get(t)
                    .filter(|c| c.at.elapsed() < TTL)
                    .map(|c| (t.clone(), c.annotations.clone()))
            })
            .collect()
    }

    /// run every enricher that handles this target's kind, cache the result, and
    /// return it. synchronous, so callers run it off the hot path. a fresh cache
    /// entry short-circuits the enrichers.
    pub fn resolve(&self, target: &EnrichTarget) -> Vec<Annotation> {
        if let Some(hit) = self
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(target)
            .filter(|c| c.at.elapsed() < TTL)
        {
            return hit.annotations.clone();
        }

        let kind = match target {
            EnrichTarget::Endpoint(_) => TargetKind::Endpoint,
            EnrichTarget::App(_) => TargetKind::App,
        };
        let mut annotations = Vec::new();
        for enricher in &self.enrichers {
            if enricher.targets().contains(&kind) {
                annotations.extend(enricher.enrich(target));
            }
        }

        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        store(&mut cache, target.clone(), annotations.clone(), Instant::now());
        drop(cache);
        annotations
    }
}

impl Default for EnrichmentRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_core::{AppId, Severity};

    fn key(index: usize) -> EnrichTarget {
        EnrichTarget::App(AppId(format!("test-{index}")))
    }

    fn sample() -> Vec<Annotation> {
        vec![Annotation::text("test", "example", "cached", Severity::Info)]
    }

    #[test]
    fn exact_expiry_drops_the_stale_prefix_without_dropping_a_refresh() {
        let start = Instant::now();
        let mut cache = Cache::with_hasher(RandomState::new());
        for index in 0..3 {
            store(&mut cache, key(index), sample(), start);
        }
        let later = start + Duration::from_secs(1);
        store(&mut cache, key(1), vec![], later);
        store(&mut cache, key(3), vec![], start + TTL - Duration::from_nanos(1));
        assert_eq!(cache.len(), 4);
        store(&mut cache, key(4), vec![], start + TTL);
        assert_eq!(cache.len(), 3);
        assert!(!cache.contains_key(&key(0)));
        assert!(!cache.contains_key(&key(2)));
        assert!(cache.get(&key(1)).unwrap().annotations.is_empty());
        store(&mut cache, key(5), vec![], later + TTL);
        assert!(!cache.contains_key(&key(1)));
        assert_eq!(cache.len(), 3);
    }

    #[test]
    fn a_long_pause_does_not_make_one_insert_sweep_the_entire_cache() {
        let start = Instant::now();
        let mut cache = Cache::with_hasher(RandomState::new());
        for index in 0..2 * EXPIRY_BATCH {
            store(&mut cache, key(index), sample(), start);
        }
        store(&mut cache, key(100), vec![], start + TTL);
        assert_eq!(cache.len(), EXPIRY_BATCH + 1);
        store(&mut cache, key(101), vec![], start + TTL);
        assert_eq!(cache.len(), 2);
        assert!(cache.contains_key(&key(100)));
        assert!(cache.contains_key(&key(101)));
    }

    #[test]
    fn a_full_cache_evicts_in_resolution_order_not_read_order() {
        let registry = EnrichmentRegistry::new();
        let now = Instant::now();
        {
            let mut cache = registry.cache.lock().unwrap();
            for index in 0..MAX_CACHE {
                store(&mut cache, key(index), vec![], now);
            }
            store(&mut cache, key(0), sample(), now);
            assert_eq!(cache.len(), MAX_CACHE);
        }
        assert_eq!(registry.resolve(&key(0)), sample());
        assert_eq!(registry.cached_for(&[key(1)]), vec![(key(1), vec![])]);
        registry.resolve(&key(MAX_CACHE));
        let cache = registry.cache.lock().unwrap();
        assert_eq!(cache.len(), MAX_CACHE);
        assert!(cache.contains_key(&key(0)));
        assert!(!cache.contains_key(&key(1)));
        assert!(cache.contains_key(&key(MAX_CACHE)));
    }
}
