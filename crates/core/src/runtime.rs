//! Runtime utilities: bounded LRU cache, lazy memoization, singleflight TTL
//! promise cache, in-flight deduplication, and bounded-concurrency mapping.
//!
//! Port of `packages/core/src/runtime.ts`.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use futures::FutureExt;
use futures::future::{BoxFuture, Shared};
use tokio::sync::Semaphore;

/// Validation failure for a numeric configuration argument; the message
/// matches the TS assertion text exactly.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct RuntimeConfigError(pub String);

type SharedMap<K, V> = HashMap<K, V>;

fn lock_or_recover<'a, T>(
    guard: Result<MutexGuard<'a, T>, PoisonError<MutexGuard<'a, T>>>,
) -> MutexGuard<'a, T> {
    guard.unwrap_or_else(PoisonError::into_inner)
}

/// Lazy memoization keyed by an arbitrary key. Concurrent callers for the
/// same key share the single computed value.
pub fn memoize_by_key<K, V, F>(load: F) -> impl Fn(&K) -> V
where
    K: Eq + std::hash::Hash + Clone,
    V: Clone,
    F: Fn(&K) -> V,
{
    let cache: Arc<Mutex<SharedMap<K, V>>> = Arc::new(Mutex::new(HashMap::new()));
    move |key: &K| {
        let mut cache = lock_or_recover(cache.lock());
        if let Some(value) = cache.get(key) {
            return value.clone();
        }
        let value = load(key);
        cache.insert(key.clone(), value.clone());
        value
    }
}

struct LruInner<K, V> {
    map: SharedMap<K, V>,
    order: VecDeque<K>,
}

impl<K, V> Default for LruInner<K, V> {
    fn default() -> Self {
        Self { map: HashMap::new(), order: VecDeque::new() }
    }
}

/// Least-recently-used cache with a hard entry bound (`moka`-free:
/// `Mutex<HashMap>` plus an ordering queue).
///
/// `get` promotes the touched entry; `set` evicts least-recently-used entries
/// once the capacity is reached and returns the inserted value.
pub struct BoundedLruCache<K, V> {
    max_entries: usize,
    inner: Mutex<LruInner<K, V>>,
}

impl<K, V> fmt::Debug for BoundedLruCache<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedLruCache")
            .field("max_entries", &self.max_entries)
            .finish_non_exhaustive()
    }
}

impl<K, V> BoundedLruCache<K, V>
where
    K: Eq + std::hash::Hash + Clone,
    V: Clone,
{
    /// Build a bounded LRU cache; `maxEntries` must be a positive integer.
    pub fn try_new(max_entries: usize) -> Result<Self, RuntimeConfigError> {
        if max_entries < 1 {
            return Err(RuntimeConfigError("maxEntries must be a positive integer".to_owned()));
        }
        Ok(Self { max_entries, inner: Mutex::new(LruInner::default()) })
    }

    pub fn size(&self) -> usize {
        lock_or_recover(self.inner.lock()).map.len()
    }

    pub fn has(&self, key: &K) -> bool {
        lock_or_recover(self.inner.lock()).map.contains_key(key)
    }

    pub fn get(&self, key: &K) -> Option<V> {
        let mut inner = lock_or_recover(self.inner.lock());
        let value = inner.map.get(key).cloned()?;
        if let Some(position) = inner.order.iter().position(|k| k == key) {
            inner.order.remove(position);
        }
        inner.order.push_back(key.clone());
        Some(value)
    }

    pub fn set(&self, key: K, value: V) -> V {
        let mut inner = lock_or_recover(self.inner.lock());
        if inner.map.remove(&key).is_some() {
            inner.order.retain(|k| k != &key);
        }
        while inner.map.len() >= self.max_entries {
            match inner.order.pop_front() {
                Some(oldest) => {
                    inner.map.remove(&oldest);
                }
                None => break,
            }
        }
        inner.map.insert(key.clone(), value.clone());
        inner.order.push_back(key);
        value
    }

    pub fn delete(&self, key: &K) -> bool {
        let mut inner = lock_or_recover(self.inner.lock());
        if inner.map.remove(key).is_some() {
            inner.order.retain(|k| k != key);
            true
        } else {
            false
        }
    }

    pub fn delete_where(&self, predicate: impl Fn(&K, &V) -> bool) -> usize {
        let mut inner = lock_or_recover(self.inner.lock());
        let doomed: Vec<K> =
            inner.map.iter().filter(|(k, v)| predicate(k, v)).map(|(k, _)| k.clone()).collect();
        let deleted = doomed.len();
        for key in doomed {
            inner.map.remove(&key);
            inner.order.retain(|k| k != &key);
        }
        deleted
    }

    pub fn clear(&self) {
        *lock_or_recover(self.inner.lock()) = LruInner::default();
    }
}

struct TtlEntry<T, E> {
    expires_at_ms: u64,
    generation: u64,
    future: Shared<BoxFuture<'static, Result<T, E>>>,
}

/// Singleflight TTL promise cache (`createTtlPromiseCache` equivalent).
///
/// Concurrent `get`s for one key share the same in-flight future; failed
/// loads are evicted eagerly so the next read retries; expiry is evaluated
/// against a caller-injectable millisecond clock (tests pass synthetic times).
pub struct TtlPromiseCache<T, E> {
    ttl_ms: u64,
    load: Arc<dyn Fn(String) -> BoxFuture<'static, Result<T, E>> + Send + Sync>,
    entries: Arc<Mutex<HashMap<String, TtlEntry<T, E>>>>,
    next_generation: AtomicU64,
}

impl<T, E> fmt::Debug for TtlPromiseCache<T, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TtlPromiseCache").field("ttl_ms", &self.ttl_ms).finish_non_exhaustive()
    }
}

impl<T, E> TtlPromiseCache<T, E>
where
    T: Clone + Send + Sync + 'static,
    E: Clone + Send + Sync + 'static,
{
    /// Build the cache; `ttlMs` must be a positive integer.
    pub fn try_new<F, Fut>(load: F, ttl_ms: u64) -> Result<Self, RuntimeConfigError>
    where
        F: Fn(String) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<T, E>> + Send + 'static,
    {
        if ttl_ms < 1 {
            return Err(RuntimeConfigError("ttlMs must be a positive integer".to_owned()));
        }
        Ok(Self {
            ttl_ms,
            load: Arc::new(move |key| Box::pin(load(key))),
            entries: Arc::new(Mutex::new(HashMap::new())),
            next_generation: AtomicU64::new(0),
        })
    }

    /// Fetch-or-load the value for `key`; `now` overrides the wall clock in
    /// milliseconds for deterministic expiry testing.
    pub fn get(&self, key: &str, now: Option<u64>) -> Shared<BoxFuture<'static, Result<T, E>>> {
        let now = now.unwrap_or_else(current_time_ms);
        let mut entries = lock_or_recover(self.entries.lock());
        if let Some(entry) = entries.get(key)
            && entry.expires_at_ms > now
        {
            return entry.future.clone();
        }

        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let loader = Arc::clone(&self.load);
        let load_key = key.to_owned();
        let cleanup_entries = Arc::clone(&self.entries);
        let cleanup_key = key.to_owned();
        let future: BoxFuture<'static, Result<T, E>> = Box::pin(async move {
            let result = (loader)(load_key).await;
            if result.is_err() {
                let mut entries = lock_or_recover(cleanup_entries.lock());
                if entries.get(&cleanup_key).is_some_and(|e| e.generation == generation) {
                    entries.remove(&cleanup_key);
                }
            }
            result
        });
        let shared = future.shared();

        entries.insert(
            key.to_owned(),
            TtlEntry {
                expires_at_ms: now.saturating_add(self.ttl_ms),
                generation,
                future: shared.clone(),
            },
        );
        drop(entries);
        shared
    }

    /// Invalidate one key, or the whole cache when `key` is `None`.
    pub fn invalidate(&self, key: Option<&str>) {
        let mut entries = lock_or_recover(self.entries.lock());
        match key {
            Some(key) => {
                entries.remove(key);
            }
            None => entries.clear(),
        }
    }

    pub fn size(&self) -> usize {
        lock_or_recover(self.entries.lock()).len()
    }
}

fn current_time_ms() -> u64 {
    let millis = chrono::Utc::now().timestamp_millis();
    let positive = millis.max(0);
    u64::try_from(positive).unwrap_or(0)
}

struct InFlightEntry<V> {
    generation: u64,
    future: Shared<BoxFuture<'static, V>>,
}

/// Shares only still-active work: concurrent `run`s for one key await the
/// same future; the entry disappears once that work settles (success or
/// failure). Share failures by making `V` a `Result`.
pub struct InFlightDeduper<K, V>
where
    K: Eq + std::hash::Hash + Clone + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    in_flight: Arc<Mutex<HashMap<K, InFlightEntry<V>>>>,
    next_generation: AtomicU64,
}

impl<K, V> fmt::Debug for InFlightDeduper<K, V>
where
    K: Eq + std::hash::Hash + Clone + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InFlightDeduper").field("size", &self.size()).finish_non_exhaustive()
    }
}

impl<K, V> Default for InFlightDeduper<K, V>
where
    K: Eq + std::hash::Hash + Clone + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> InFlightDeduper<K, V>
where
    K: Eq + std::hash::Hash + Clone + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    pub fn new() -> Self {
        Self { in_flight: Arc::new(Mutex::new(HashMap::new())), next_generation: AtomicU64::new(0) }
    }

    pub fn size(&self) -> usize {
        lock_or_recover(self.in_flight.lock()).len()
    }

    /// Run `load` under the dedupe key; concurrent callers share the future.
    ///
    /// Port of the TS semantics exactly: the entry is registered synchronously
    /// before returning (`in_flight.set(key, promise)`), so it is visible to
    /// `size()` immediately, and cleanup is driven by the work settling — not
    /// by observers — matching the detached `.finally` handler that keeps the
    /// promise alive until settlement even when every observer drops it.
    pub fn run<F, Fut>(&self, key: &K, load: F) -> Shared<BoxFuture<'static, V>>
    where
        K: Send + Sync,
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = V> + Send + 'static,
        V: Clone + Send + Sync + 'static,
    {
        let mut in_flight = lock_or_recover(self.in_flight.lock());
        if let Some(entry) = in_flight.get(key) {
            return entry.future.clone();
        }
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let registry = Arc::clone(&self.in_flight);
        let cleanup_key = key.clone();
        let work: BoxFuture<'static, V> = Box::pin(async move {
            let value = load().await;
            // Remove synchronously during the final poll, before any observer
            // sees the settled value (deterministic drop). The identity guard
            // keeps a late settler from deleting a newer entry inserted under
            // the same key after this one was replaced.
            let mut in_flight = lock_or_recover(registry.lock());
            if in_flight.get(&cleanup_key).is_some_and(|e| e.generation == generation) {
                in_flight.remove(&cleanup_key);
            }
            value
        });
        let shared = work.shared();
        in_flight.insert(key.clone(), InFlightEntry { generation, future: shared.clone() });
        // `Shared` polls its inner future only while some observer is polled;
        // a caller that drops the returned future unawaited would leak the
        // entry forever. Drive one detached copy so settle-time removal is
        // guaranteed regardless of observers (the `.finally` guarantee).
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(shared.clone());
        }
        shared
    }
}

/// Semaphore-backed limiter mirroring `createAsyncLimiter`.
#[derive(Debug, Clone)]
pub struct AsyncLimiter {
    semaphore: Arc<Semaphore>,
}

impl AsyncLimiter {
    /// Build the limiter; `concurrency` must be a positive integer.
    pub fn try_new(concurrency: usize) -> Result<Self, RuntimeConfigError> {
        if concurrency < 1 {
            return Err(RuntimeConfigError("concurrency must be a positive integer".to_owned()));
        }
        Ok(Self { semaphore: Arc::new(Semaphore::new(concurrency)) })
    }

    /// Run `work` once a permit is available, holding it across the await.
    pub async fn run<T, F, Fut>(&self, work: F) -> T
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = T>,
    {
        match self.semaphore.acquire().await {
            Ok(_permit) => work().await,
            // The semaphore is never closed; treat a close as unbounded.
            Err(_) => work().await,
        }
    }
}

#[derive(Debug)]
pub enum ConcurrencyError<E> {
    InvalidConcurrency,
    Task(E),
}

impl<E: fmt::Display> fmt::Display for ConcurrencyError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConcurrency => f.write_str("concurrency must be a positive integer"),
            Self::Task(e) => write!(f, "task failed: {e}"),
        }
    }
}

impl<E: fmt::Display + std::error::Error + 'static> std::error::Error for ConcurrencyError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidConcurrency => None,
            Self::Task(e) => Some(e),
        }
    }
}

/// Map every item through `worker`, running at most `concurrency` workers at
/// once while preserving input order; fails fast on the first task error.
pub async fn map_with_bounded_concurrency<T, R, E, F, Fut>(
    items: Vec<T>,
    concurrency: usize,
    worker: F,
) -> Result<Vec<R>, ConcurrencyError<E>>
where
    F: Fn(T, usize) -> Fut,
    Fut: Future<Output = Result<R, E>>,
{
    use futures::stream::{StreamExt, TryStreamExt};

    if concurrency < 1 {
        return Err(ConcurrencyError::InvalidConcurrency);
    }

    let results: Vec<(usize, R)> = futures::stream::iter(items.into_iter().enumerate())
        .map(|(index, item)| {
            let fut = worker(item, index);
            async move {
                let value = fut.await?;
                Ok((index, value))
            }
        })
        .buffer_unordered(concurrency)
        .try_collect::<Vec<(usize, R)>>()
        .await
        .map_err(ConcurrencyError::Task)?;

    let mut ordered = results;
    ordered.sort_by_key(|(index, _)| *index);
    Ok(ordered.into_iter().map(|(_, value)| value).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn memoize_by_key_caches_falsy_values() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let load = memoize_by_key(move |key: &String| {
            counter.fetch_add(1, Ordering::SeqCst);
            if key == "zero" { 0 } else { 1 }
        });

        assert_eq!(load(&"zero".to_owned()), 0);
        assert_eq!(load(&"zero".to_owned()), 0);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn bounded_lru_cache_evicts_the_least_recently_used_entry() {
        let cache: BoundedLruCache<String, i32> =
            BoundedLruCache::try_new(2).unwrap_or_else(|e| panic!("{e}"));
        cache.set("a".to_owned(), 1);
        cache.set("b".to_owned(), 2);
        assert_eq!(cache.get(&"a".to_owned()), Some(1));
        cache.set("c".to_owned(), 3);

        assert_eq!(cache.get(&"b".to_owned()), None);
        assert_eq!(cache.get(&"a".to_owned()), Some(1));
        assert_eq!(cache.get(&"c".to_owned()), Some(3));
    }

    #[test]
    fn bounded_lru_cache_exposes_has_delete_delete_where_clear_size() {
        let cache: BoundedLruCache<String, i32> =
            BoundedLruCache::try_new(4).unwrap_or_else(|e| panic!("{e}"));
        cache.set("a".to_owned(), 1);
        cache.set("b".to_owned(), 2);
        cache.set("c".to_owned(), 3);

        assert_eq!(cache.size(), 3);
        assert!(cache.has(&"a".to_owned()));
        assert!(!cache.has(&"missing".to_owned()));
        assert_eq!(cache.get(&"missing".to_owned()), None);

        assert!(cache.delete(&"a".to_owned()));
        assert!(!cache.delete(&"a".to_owned()));
        assert!(!cache.has(&"a".to_owned()));

        assert_eq!(cache.delete_where(|_, value| *value > 2), 1);
        assert!(!cache.has(&"c".to_owned()));
        assert!(cache.has(&"b".to_owned()));

        cache.clear();
        assert_eq!(cache.size(), 0);
    }

    #[test]
    fn bounded_lru_cache_rejects_a_non_positive_capacity() {
        let error: RuntimeConfigError = BoundedLruCache::<String, i32>::try_new(0)
            .err()
            .unwrap_or_else(|| panic!("zero capacity must be rejected"));
        assert_eq!(error.to_string(), "maxEntries must be a positive integer");
    }

    #[tokio::test]
    async fn ttl_promise_cache_shares_in_flight_loads_and_evicts_failed_loads() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let cache: TtlPromiseCache<String, String> = TtlPromiseCache::try_new(
            move |key: String| {
                let calls = Arc::clone(&counter);
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    if key == "bad" {
                        Err("boom".to_owned())
                    } else {
                        Ok(format!("{key}:{}", calls.load(Ordering::SeqCst)))
                    }
                })
            },
            10,
        )
        .unwrap_or_else(|e| panic!("{e}"));

        let first = cache.get("a", Some(100));
        let second = cache.get("a", Some(100));
        let (a1, a2) = tokio::join!(first, second);
        assert_eq!([a1, a2], [Ok("a:1".to_owned()), Ok("a:1".to_owned())]);
        assert_eq!(tokio::join!(cache.get("a", Some(105))).0, Ok("a:1".to_owned()));
        assert_eq!(tokio::join!(cache.get("a", Some(111))).0, Ok("a:2".to_owned()));
        assert_eq!(tokio::join!(cache.get("bad", Some(120))).0, Err("boom".to_owned()));
        assert_eq!(cache.size(), 1);
    }

    #[tokio::test]
    async fn ttl_promise_cache_invalidates_a_single_key_and_whole_cache() {
        let cache: TtlPromiseCache<String, String> =
            TtlPromiseCache::try_new(|key: String| Box::pin(async move { Ok(key) }), 1_000)
                .unwrap_or_else(|e| panic!("{e}"));

        let _: Result<String, String> = tokio::join!(cache.get("a", Some(0))).0;
        let _: Result<String, String> = tokio::join!(cache.get("b", Some(0))).0;
        assert_eq!(cache.size(), 2);

        cache.invalidate(Some("a"));
        assert_eq!(cache.size(), 1);

        cache.invalidate(None);
        assert_eq!(cache.size(), 0);
    }

    #[test]
    fn ttl_promise_cache_rejects_a_non_positive_ttl() {
        let error = TtlPromiseCache::<String, String>::try_new(
            |key: String| Box::pin(async move { Ok(key) }),
            0,
        )
        .err()
        .unwrap_or_else(|| panic!("zero ttl must be rejected"));
        assert_eq!(error.to_string(), "ttlMs must be a positive integer");
    }

    #[tokio::test]
    async fn in_flight_deduper_shares_only_active_work() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let dedupe: InFlightDeduper<String, i64> = InFlightDeduper::new();

        let make_load = || {
            let calls = Arc::clone(&counter);
            move || {
                let calls = Arc::clone(&calls);
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    calls.load(Ordering::SeqCst) as i64
                }) as BoxFuture<'static, i64>
            }
        };

        let key_a: String = "a".to_owned();
        let first = dedupe.run(&key_a, make_load());
        let second = dedupe.run(&key_a, make_load());
        let values = tokio::join!(first, second);
        assert_eq!([values.0, values.1], [1, 1]);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let third = dedupe.run(&key_a, make_load()).await;
        assert_eq!(third, 2);
    }

    #[tokio::test]
    async fn in_flight_deduper_drops_entries_once_work_settles() {
        let dedupe: InFlightDeduper<String, Result<i32, String>> = InFlightDeduper::new();
        let key_a = "a".to_owned();
        let promise = dedupe.run(&key_a, || {
            Box::pin(async move { Ok(7) }) as BoxFuture<'static, Result<i32, String>>
        });
        assert_eq!(dedupe.size(), 1);
        assert_eq!(promise.await, Ok(7));
        assert_eq!(dedupe.size(), 0);

        let key_b = "b".to_owned();
        let failed = dedupe.run(&key_b, || {
            Box::pin(async move { Err("boom".to_owned()) })
                as BoxFuture<'static, Result<i32, String>>
        });
        assert_eq!(failed.await, Err("boom".to_owned()));
        assert_eq!(dedupe.size(), 0);
    }

    #[tokio::test]
    async fn async_limiter_bounds_active_work() {
        let limiter = AsyncLimiter::try_new(2).unwrap_or_else(|e| panic!("{e}"));
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));

        let mut tasks = Vec::new();
        for value in 1..=4 {
            let limiter = limiter.clone();
            let active = Arc::clone(&active);
            let max_active = Arc::clone(&max_active);
            tasks.push(async move {
                limiter
                    .run(move || {
                        let active = Arc::clone(&active);
                        let max_active = Arc::clone(&max_active);
                        Box::pin(async move {
                            let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                            max_active.fetch_max(now, Ordering::SeqCst);
                            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                            active.fetch_sub(1, Ordering::SeqCst);
                            value
                        }) as BoxFuture<'static, i32>
                    })
                    .await
            });
        }
        let results = futures::future::join_all(tasks).await;
        assert_eq!(results, vec![1, 2, 3, 4]);
        assert_eq!(max_active.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn async_limiter_and_map_reject_a_non_positive_concurrency() {
        let error = AsyncLimiter::try_new(0)
            .err()
            .unwrap_or_else(|| panic!("zero concurrency must be rejected"));
        assert_eq!(error.to_string(), "concurrency must be a positive integer");

        let map_error: ConcurrencyError<String> =
            map_with_bounded_concurrency(vec![1], 0, |n, _| async move { Ok::<i32, String>(n) })
                .await
                .err()
                .unwrap_or_else(|| panic!("zero concurrency must be rejected"));
        assert_eq!(map_error.to_string(), "concurrency must be a positive integer");
    }

    #[tokio::test]
    async fn map_with_bounded_concurrency_preserves_order() {
        let doubled: Vec<i32> =
            map_with_bounded_concurrency(vec![1, 2, 3], 2, |value, _| async move {
                Ok::<i32, String>(value * 2)
            })
            .await
            .unwrap_or_else(|e| panic!("mapping must succeed: {e}"));
        assert_eq!(doubled, vec![2, 4, 6]);
    }

    #[test]
    fn current_time_ms_is_sane() {
        // Wall clock must be past 2020-01-01 for default TTL behavior.
        assert!(current_time_ms() > 1_577_836_800_000);
    }
}
