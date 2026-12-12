//! Shared, demand-paged, user-memory-backed clean file page cache.
//!
//! [`FilePageCache`] caches immutable 4 KiB clean file pages as
//! `Arc<SharedFrame>` keyed by stable `(DeviceId, inode, page_index)`. Every
//! cached frame is allocated strictly from the user memory pool (never the
//! kernel heap) and released back to the user memory pool when evicted or
//! dropped.
//!
//! Clean frames stored in the cache are **immutable** once published:
//!
//! - Multiple processes, mappings, and VFS readers can share the same clean
//!   `Arc<SharedFrame>` without copying or locking after lookup.
//! - Private mappings attach cached frames read-only (`FrameRef::Cow`), so a
//!   write fault copies into a process-private frame without ever mutating the
//!   cached clean frame.
//! - VFS mutations (`write`, `truncate`, `O_TRUNC`) invalidate affected cached
//!   pages and mark any overlapping in-flight loads invalid so stale reads can
//!   never re-populate the cache after a concurrent write or truncation.
//!
//! # Concurrency contract
//!
//! - `state` is a short-held, non-awaiting `spin::Mutex` that is **never** held
//!   across `.await`, **never** acquired from interrupt context, and **never**
//!   nested with `NativeSpace`, `SharedPageObject`, `SharedFileCache`, or any
//!   VFS lock.
//! - Frame allocation (`SharedPageObject::allocate_frame_from_bytes`) and
//!   evicted frame drops run outside `state`, so `UserMemoryPool`'s
//!   `IrqSafeMutex` is never nested inside `state`.
//! - Concurrent misses on the same [`PageCacheKey`] deduplicate through an
//!   in-flight table: followers arm their [`helios_sync::NotifyWaiter`] before
//!   releasing `state`, and the leader removes the slot and calls
//!   `notify_all()` on completion or drop (cancellation-safe via RAII), so no
//!   waiter can lose a wakeup or hang.
//! - Statistics counters are lock-free `AtomicU64` values with `Relaxed`
//!   ordering so inspection never contends with lookups.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use bytes::Bytes;
use helios_hal::fs::DeviceId;
use helios_hal::native::SharedFrame;
use helios_hal::pmm::PhysFrame;
use helios_sync::Notify;
use spin::Mutex;
use thiserror::Error;

use crate::memory::SharedPageObject;

const PAGE_SIZE: u64 = PhysFrame::SIZE as u64;
/// Fallback capacity when no machine user-memory pool is installed yet.
const DEFAULT_FALLBACK_MAX_PAGES: usize = 1024;
/// Upper bound on automatic cache sizing (256 MiB of clean cached file pages).
const MAX_MACHINE_MAX_PAGES: usize = 65_536;
/// Number of clean cached pages reclaimed on self-eviction when user-pool
/// frame allocation fails with out-of-memory.
const OOM_SELF_RECLAIM_PAGES: usize = 16;

/// Stable filesystem identity of a cached regular file (`(DeviceId, inode)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileCacheKey {
    pub device: DeviceId,
    pub inode: u64,
}

impl Ord for FileCacheKey {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        (self.device.raw(), self.inode).cmp(&(other.device.raw(), other.inode))
    }
}

impl PartialOrd for FileCacheKey {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl FileCacheKey {
    pub const fn new(device: DeviceId, inode: u64) -> Self {
        Self { device, inode }
    }
}

/// Stable identity of one 4 KiB page inside a cached file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PageCacheKey {
    pub file: FileCacheKey,
    pub page_index: u64,
}

impl PageCacheKey {
    pub const fn new(file: FileCacheKey, page_index: u64) -> Self {
        Self { file, page_index }
    }
}

/// Failure loading a page through [`FilePageCache`].
#[derive(Debug, PartialEq, Eq, Error)]
pub enum PageCacheError<E> {
    #[error("user memory pool exhausted while allocating clean file page")]
    OutOfMemory,
    #[error("backing read failed: {0}")]
    Io(E),
}

/// Snapshot of [`FilePageCache`] residency and lifetime counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilePageCacheStats {
    pub cached_pages: usize,
    pub cached_bytes: u64,
    pub max_pages: usize,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub invalidations: u64,
    pub dedup_waits: u64,
}

/// Result of a [`FilePageCache::reclaim_pages`] pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReclaimReport {
    /// Total cache entries removed from the cache index.
    pub evicted_entries: usize,
    /// Entries whose removal dropped the final `Arc<SharedFrame>` reference and
    /// immediately returned a 4 KiB frame to the user memory pool.
    pub freed_frames: usize,
}

struct CachedPage {
    frame: Arc<SharedFrame>,
    tick: u64,
}

struct InFlightSlot {
    notify: Notify,
    invalidated: AtomicBool,
}

impl InFlightSlot {
    fn new() -> Self {
        Self {
            notify: Notify::new(),
            invalidated: AtomicBool::new(false),
        }
    }

    fn mark_invalidated(&self) {
        self.invalidated.store(true, Ordering::Release);
    }

    fn is_invalidated(&self) -> bool {
        self.invalidated.load(Ordering::Acquire)
    }
}

struct CacheState {
    max_pages: usize,
    next_tick: u64,
    pages: BTreeMap<PageCacheKey, CachedPage>,
    lru: BTreeMap<u64, PageCacheKey>,
    in_flight: BTreeMap<PageCacheKey, Arc<InFlightSlot>>,
}

impl CacheState {
    fn new(max_pages: usize) -> Self {
        Self {
            max_pages,
            next_tick: 1,
            pages: BTreeMap::new(),
            lru: BTreeMap::new(),
            in_flight: BTreeMap::new(),
        }
    }

    fn alloc_tick(&mut self) -> u64 {
        let tick = self.next_tick;
        self.next_tick = self.next_tick.wrapping_add(1);
        tick
    }

    fn touch(&mut self, key: PageCacheKey) -> Option<Arc<SharedFrame>> {
        let new_tick = self.alloc_tick();
        let entry = self.pages.get_mut(&key)?;
        let old_tick = entry.tick;
        entry.tick = new_tick;
        let frame = Arc::clone(&entry.frame);
        self.lru.remove(&old_tick);
        self.lru.insert(new_tick, key);
        Some(frame)
    }

    fn remove_key(&mut self, key: PageCacheKey) -> Option<Arc<SharedFrame>> {
        let removed = self.pages.remove(&key)?;
        self.lru.remove(&removed.tick);
        Some(removed.frame)
    }

    /// Evicts oldest entries until `pages.len() <= target_len`, preferring
    /// unmapped frames (`Arc::strong_count == 1`) that immediately return
    /// physical memory to the user pool. Evicted frames are returned so the
    /// caller drops them outside the lock.
    fn evict_down_to(&mut self, target_len: usize, evicted: &mut Vec<Arc<SharedFrame>>) {
        if self.pages.len() <= target_len {
            return;
        }
        let needed = self.pages.len() - target_len;
        let mut unmapped_keys = Vec::new();
        for &key in self.lru.values() {
            if unmapped_keys.len() >= needed {
                break;
            }
            if let Some(entry) = self.pages.get(&key)
                && Arc::strong_count(&entry.frame) == 1
            {
                unmapped_keys.push(key);
            }
        }
        for key in unmapped_keys {
            if let Some(frame) = self.remove_key(key) {
                evicted.push(frame);
            }
        }
        while self.pages.len() > target_len {
            let Some((_, oldest_key)) = self.lru.pop_first() else {
                break;
            };
            if let Some(removed) = self.pages.remove(&oldest_key) {
                evicted.push(removed.frame);
            }
        }
    }
}

struct FilePageCacheInner {
    state: Mutex<CacheState>,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
    invalidations: AtomicU64,
    dedup_waits: AtomicU64,
}

struct InFlightGuard<'a> {
    inner: &'a FilePageCacheInner,
    key: PageCacheKey,
    slot: Arc<InFlightSlot>,
    armed: bool,
}

impl<'a> InFlightGuard<'a> {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        {
            let mut state = self.inner.state.lock();
            if let Some(existing) = state.in_flight.get(&self.key)
                && Arc::ptr_eq(existing, &self.slot)
            {
                state.in_flight.remove(&self.key);
            }
        }
        self.slot.notify.notify_all();
    }
}

/// Shared clean file page cache backed strictly by user-pool [`SharedFrame`]s.
///
/// Cheap to clone (`Arc` handle); carries no global mutable state.
#[derive(Clone)]
pub struct FilePageCache {
    inner: Arc<FilePageCacheInner>,
}

impl core::fmt::Debug for FilePageCache {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("FilePageCache")
            .field("stats", &self.stats())
            .finish()
    }
}

impl FilePageCache {
    /// Creates a bounded [`FilePageCache`] holding at most `max_pages` clean
    /// 4 KiB frames in the cache index.
    pub fn new(max_pages: usize) -> Self {
        Self {
            inner: Arc::new(FilePageCacheInner {
                state: Mutex::new(CacheState::new(max_pages)),
                hits: AtomicU64::new(0),
                misses: AtomicU64::new(0),
                evictions: AtomicU64::new(0),
                invalidations: AtomicU64::new(0),
                dedup_waits: AtomicU64::new(0),
            }),
        }
    }

    /// Creates a [`FilePageCache`] sized to a bounded fraction (25%) of the
    /// installed user-memory pool, or [`DEFAULT_FALLBACK_MAX_PAGES`] when no
    /// machine pool is installed yet.
    pub fn for_machine() -> Self {
        let max_pages = crate::memory::installed_user_memory_pool().map_or(
            DEFAULT_FALLBACK_MAX_PAGES,
            |pool| {
                let pool_pages = pool.stats().total_bytes / PhysFrame::SIZE;
                if pool_pages == 0 {
                    DEFAULT_FALLBACK_MAX_PAGES
                } else {
                    (pool_pages / 4).clamp(1, MAX_MACHINE_MAX_PAGES)
                }
            },
        );
        Self::new(max_pages)
    }

    /// Maximum number of cached 4 KiB pages retained by this cache.
    pub fn max_pages(&self) -> usize {
        self.inner.state.lock().max_pages
    }

    /// Fast-path check whether the cache currently holds any cached pages or
    /// in-flight demand loads. When `false`, write/truncate invalidation needs
    /// no metadata lookup.
    pub fn has_cached_or_in_flight(&self) -> bool {
        let state = self.inner.state.lock();
        !state.pages.is_empty() || !state.in_flight.is_empty()
    }

    /// Number of 4 KiB pages currently held in the cache index.
    pub fn resident_pages(&self) -> usize {
        self.inner.state.lock().pages.len()
    }

    /// Total bytes of clean pages currently held in the cache index.
    pub fn cached_bytes(&self) -> u64 {
        (self.resident_pages() as u64).saturating_mul(PAGE_SIZE)
    }

    /// Returns a snapshot of residency and hit/miss/eviction counters.
    pub fn stats(&self) -> FilePageCacheStats {
        let (cached_pages, max_pages) = {
            let state = self.inner.state.lock();
            (state.pages.len(), state.max_pages)
        };
        FilePageCacheStats {
            cached_pages,
            cached_bytes: (cached_pages as u64).saturating_mul(PAGE_SIZE),
            max_pages,
            hits: self.inner.hits.load(Ordering::Relaxed),
            misses: self.inner.misses.load(Ordering::Relaxed),
            evictions: self.inner.evictions.load(Ordering::Relaxed),
            invalidations: self.inner.invalidations.load(Ordering::Relaxed),
            dedup_waits: self.inner.dedup_waits.load(Ordering::Relaxed),
        }
    }

    /// Looks up a cached clean page without performing I/O, refreshing its LRU
    /// recency on hit.
    pub fn get(&self, key: PageCacheKey) -> Option<Arc<SharedFrame>> {
        let frame = self.inner.state.lock().touch(key);
        if frame.is_some() {
            self.inner.hits.fetch_add(1, Ordering::Relaxed);
        }
        frame
    }

    /// Safely copies bytes out of a cached clean page starting at `page_offset`
    /// without exposing raw frame pointers. Returns `None` on cache miss.
    pub fn read_page_into(
        &self,
        key: PageCacheKey,
        page_offset: usize,
        dst: &mut [u8],
    ) -> Option<usize> {
        let frame = self.get(key)?;
        Some(SharedPageObject::read_frame_slice(&frame, page_offset, dst))
    }

    /// Returns the cached immutable clean [`Arc<SharedFrame>`] for `key`,
    /// loading it asynchronously via `load` on miss and deduplicating
    /// concurrent faults on the same `key`.
    ///
    /// If `invalidate_range`, `truncate`, or `invalidate_file` covers `key`
    /// while `load` is in flight, the loaded frame is returned to this caller
    /// without poisoning the cache with potentially stale bytes, and waiting
    /// peers re-load against the updated file state.
    pub async fn get_or_load<E, Fut>(
        &self,
        key: PageCacheKey,
        load: impl FnOnce() -> Fut,
    ) -> Result<Arc<SharedFrame>, PageCacheError<E>>
    where
        Fut: Future<Output = Result<Bytes, E>>,
    {
        let mut load = Some(load);
        loop {
            enum Action {
                Hit(Arc<SharedFrame>),
                Wait(Arc<InFlightSlot>, helios_sync::NotifyWaiter),
                Load(Arc<InFlightSlot>),
            }

            let action = {
                let mut state = self.inner.state.lock();
                if let Some(frame) = state.touch(key) {
                    Action::Hit(frame)
                } else if let Some(existing) = state.in_flight.get(&key) {
                    let slot = Arc::clone(existing);
                    // Arm waiter BEFORE releasing `state` so no completion
                    // `notify_all()` can be lost (AGENTS.md §4).
                    let waiter = slot.notify.waiter();
                    Action::Wait(slot, waiter)
                } else {
                    let slot = Arc::new(InFlightSlot::new());
                    state.in_flight.insert(key, Arc::clone(&slot));
                    Action::Load(slot)
                }
            };

            match action {
                Action::Hit(frame) => {
                    self.inner.hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(frame);
                }
                Action::Wait(slot, mut waiter) => {
                    self.inner.dedup_waits.fetch_add(1, Ordering::Relaxed);
                    core::future::poll_fn(|cx| slot.notify.poll_notified(cx, &mut waiter)).await;
                }
                Action::Load(slot) => {
                    self.inner.misses.fetch_add(1, Ordering::Relaxed);
                    let mut guard = InFlightGuard {
                        inner: &self.inner,
                        key,
                        slot: Arc::clone(&slot),
                        armed: true,
                    };

                    let loader = load
                        .take()
                        .expect("leader executes load closure at most once");
                    let bytes = loader().await.map_err(PageCacheError::Io)?;
                    let frame = self.allocate_clean_frame(&bytes)?;

                    let mut evicted = Vec::new();
                    {
                        let mut state = self.inner.state.lock();
                        if let Some(existing) = state.in_flight.get(&key)
                            && Arc::ptr_eq(existing, &slot)
                        {
                            state.in_flight.remove(&key);
                        }
                        if !slot.is_invalidated() && state.max_pages > 0 {
                            if let Some(old) = state.remove_key(key) {
                                evicted.push(old);
                            }
                            let target = state.max_pages.saturating_sub(1);
                            state.evict_down_to(target, &mut evicted);
                            let tick = state.alloc_tick();
                            state.pages.insert(
                                key,
                                CachedPage {
                                    frame: Arc::clone(&frame),
                                    tick,
                                },
                            );
                            state.lru.insert(tick, key);
                        }
                    }
                    guard.disarm();
                    slot.notify.notify_all();
                    let eviction_count = evicted.len() as u64;
                    drop(evicted);
                    if eviction_count > 0 {
                        self.inner
                            .evictions
                            .fetch_add(eviction_count, Ordering::Relaxed);
                    }
                    return Ok(frame);
                }
            }
        }
    }

    /// Reads up to `max_bytes` from `file` (whose current size is `file_size`)
    /// starting at `offset` through the clean page cache, demand-loading any
    /// missing 4 KiB page via `load_page(page_index)`.
    pub async fn read_file_range<E, Fut>(
        &self,
        file: FileCacheKey,
        file_size: u64,
        offset: u64,
        max_bytes: usize,
        mut load_page: impl FnMut(u64) -> Fut,
    ) -> Result<Bytes, PageCacheError<E>>
    where
        Fut: Future<Output = Result<Bytes, E>>,
    {
        if max_bytes == 0 || offset >= file_size {
            return Ok(Bytes::new());
        }
        let available = file_size - offset;
        let to_read = (max_bytes as u64).min(available) as usize;
        let mut out = alloc::vec![0u8; to_read];
        let mut done = 0usize;
        while done < to_read {
            let pos = offset.saturating_add(done as u64);
            let page_index = pos / PAGE_SIZE;
            let into_page = (pos % PAGE_SIZE) as usize;
            let step = (to_read - done).min(PhysFrame::SIZE - into_page);
            let key = PageCacheKey::new(file, page_index);
            let frame = self.get_or_load(key, || load_page(page_index)).await?;
            let copied =
                SharedPageObject::read_frame_slice(&frame, into_page, &mut out[done..done + step]);
            done += copied;
            if copied < step {
                out.truncate(done);
                break;
            }
        }
        Ok(Bytes::from(out))
    }

    /// Invalidates every cached page of `file` overlapping `[offset, offset + len)`
    /// and marks matching in-flight loads invalid so stale reads are not cached.
    /// Returns the number of cached entries removed.
    pub fn invalidate_range(&self, file: FileCacheKey, offset: u64, len: u64) -> usize {
        if len == 0 {
            return 0;
        }
        let first_page = offset / PAGE_SIZE;
        let last_byte = offset.saturating_add(len - 1);
        let last_page = last_byte / PAGE_SIZE;
        let start_key = PageCacheKey::new(file, first_page);
        let end_key = PageCacheKey::new(file, last_page);
        let removed_frames = {
            let mut state = self.inner.state.lock();
            for (_, slot) in state.in_flight.range(start_key..=end_key) {
                slot.mark_invalidated();
            }
            let keys: Vec<PageCacheKey> = state
                .pages
                .range(start_key..=end_key)
                .map(|(&k, _)| k)
                .collect();
            let mut frames = Vec::with_capacity(keys.len());
            for key in keys {
                if let Some(frame) = state.remove_key(key) {
                    frames.push(frame);
                }
            }
            frames
        };
        let count = removed_frames.len();
        drop(removed_frames);
        if count > 0 {
            self.inner
                .invalidations
                .fetch_add(count as u64, Ordering::Relaxed);
        }
        count
    }

    /// Reflects a file truncation or resize to `new_size`: drops every cached
    /// page from `new_size / PAGE` onward (including any partial tail page
    /// whose bytes past `new_size` must now read as zeros) and marks matching
    /// in-flight loads invalid. Returns the number of cached entries removed.
    pub fn truncate(&self, file: FileCacheKey, new_size: u64) -> usize {
        let first_drop_page = new_size / PAGE_SIZE;
        let start_key = PageCacheKey::new(file, first_drop_page);
        let end_key = PageCacheKey::new(file, u64::MAX);
        let removed_frames = {
            let mut state = self.inner.state.lock();
            for (_, slot) in state.in_flight.range(start_key..=end_key) {
                slot.mark_invalidated();
            }
            let keys: Vec<PageCacheKey> = state
                .pages
                .range(start_key..=end_key)
                .map(|(&k, _)| k)
                .collect();
            let mut frames = Vec::with_capacity(keys.len());
            for key in keys {
                if let Some(frame) = state.remove_key(key) {
                    frames.push(frame);
                }
            }
            frames
        };
        let count = removed_frames.len();
        drop(removed_frames);
        if count > 0 {
            self.inner
                .invalidations
                .fetch_add(count as u64, Ordering::Relaxed);
        }
        count
    }

    /// Drops every cached page belonging to `file` and marks all in-flight
    /// loads for `file` invalid. Returns the number of cached entries removed.
    pub fn invalidate_file(&self, file: FileCacheKey) -> usize {
        self.truncate(file, 0)
    }

    /// Evicts up to `target_pages` oldest clean pages under memory pressure,
    /// prioritizing unmapped entries (`Arc::strong_count == 1`) that
    /// immediately return physical 4 KiB frames to the user memory pool.
    pub fn reclaim_pages(&self, target_pages: usize) -> ReclaimReport {
        if target_pages == 0 {
            return ReclaimReport::default();
        }
        let evicted = {
            let mut state = self.inner.state.lock();
            let target_len = state.pages.len().saturating_sub(target_pages);
            let mut evicted = Vec::new();
            state.evict_down_to(target_len, &mut evicted);
            evicted
        };
        let evicted_entries = evicted.len();
        let mut freed_frames = 0usize;
        for frame in evicted {
            if Arc::try_unwrap(frame).is_ok() {
                freed_frames += 1;
            }
        }
        if evicted_entries > 0 {
            self.inner
                .evictions
                .fetch_add(evicted_entries as u64, Ordering::Relaxed);
        }
        ReclaimReport {
            evicted_entries,
            freed_frames,
        }
    }

    /// Drops every cached clean page in this cache, returning the number of
    /// entries evicted.
    pub fn clear(&self) -> usize {
        let evicted = {
            let mut state = self.inner.state.lock();
            for slot in state.in_flight.values() {
                slot.mark_invalidated();
            }
            state.lru.clear();
            core::mem::take(&mut state.pages)
        };
        let count = evicted.len();
        drop(evicted);
        if count > 0 {
            self.inner
                .evictions
                .fetch_add(count as u64, Ordering::Relaxed);
        }
        count
    }

    fn allocate_clean_frame<E>(&self, bytes: &[u8]) -> Result<Arc<SharedFrame>, PageCacheError<E>> {
        match SharedPageObject::allocate_frame_from_bytes(bytes) {
            Ok(frame) => Ok(Arc::new(frame)),
            Err(_) => {
                // Reclaim clean cached frames back to the user pool and retry
                // once before reporting OOM so a warm page cache never starves
                // active allocations.
                let report = self.reclaim_pages(OOM_SELF_RECLAIM_PAGES);
                if report.freed_frames == 0 {
                    let _ = self.reclaim_pages(usize::MAX);
                }
                SharedPageObject::allocate_frame_from_bytes(bytes)
                    .map(Arc::new)
                    .map_err(|_| PageCacheError::OutOfMemory)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use core::sync::atomic::AtomicUsize;
    use core::task::{Context, Poll, Waker};
    use helios_hal::cpu::ProcessorId;
    use spin::Once;

    use crate::memory::{UserMemoryPool, install_user_memory_pool, user_heap_stats};
    use crate::test_processor_identity;

    static POOL_INIT: Once<()> = Once::new();

    fn ensure_pool() {
        test_processor_identity::set(ProcessorId::new(0));
        POOL_INIT.call_once(|| {
            if crate::memory::installed_user_memory_pool().is_some() {
                return;
            }
            let backing = alloc::boxed::Box::leak(vec![0u8; 4 * 1024 * 1024].into_boxed_slice());
            let base = backing.as_ptr() as usize;
            let aligned = base.next_multiple_of(PhysFrame::SIZE);
            let end = (base + backing.len()) & !(PhysFrame::SIZE - 1);
            install_user_memory_pool(UserMemoryPool::single_node(1, &[(aligned, end)]));
        });
    }

    fn poll_ready<F: Future>(future: F) -> F::Output {
        let mut fut = core::pin::pin!(future);
        match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("test future unexpectedly yielded"),
        }
    }

    #[test]
    fn clean_page_sharing_and_zero_leak_drop() {
        ensure_pool();
        let baseline = user_heap_stats().allocated_bytes;

        {
            let cache = FilePageCache::new(16);
            let file = FileCacheKey::new(DeviceId::new(10), 42);
            let key = PageCacheKey::new(file, 0);
            let loads = AtomicUsize::new(0);

            let first = poll_ready(cache.get_or_load(key, || async {
                loads.fetch_add(1, Ordering::SeqCst);
                Ok::<_, ()>(Bytes::from_static(b"hello page cache"))
            }))
            .expect("initial load succeeds");
            let second = poll_ready(cache.get_or_load(key, || async {
                loads.fetch_add(1, Ordering::SeqCst);
                Ok::<_, ()>(Bytes::from_static(b"must not run"))
            }))
            .expect("second lookup hits cache");

            assert_eq!(loads.load(Ordering::SeqCst), 1);
            assert!(
                Arc::ptr_eq(&first, &second),
                "clean cached page must be shared via identical Arc<SharedFrame>"
            );
            assert_eq!(cache.resident_pages(), 1);
            assert_eq!(cache.cached_bytes(), PAGE_SIZE);

            let mut buf = [0u8; 16];
            assert_eq!(cache.read_page_into(key, 0, &mut buf), Some(16));
            assert_eq!(&buf, b"hello page cache");
            // Tail beyond file bytes is strictly zero-filled.
            let mut tail = [0xffu8; 8];
            assert_eq!(cache.read_page_into(key, 16, &mut tail), Some(8));
            assert_eq!(&tail, &[0u8; 8]);

            let stats = cache.stats();
            assert_eq!(stats.misses, 1);
            assert_eq!(stats.hits, 3); // second get_or_load + 2 read_page_into
            drop(first);
            drop(second);
        }

        assert_eq!(
            user_heap_stats().allocated_bytes,
            baseline,
            "dropping FilePageCache must return every user-pool frame with zero leak"
        );
    }

    #[test]
    fn concurrent_demand_load_deduplicates_io_and_handles_cancellation() {
        ensure_pool();
        let cache = FilePageCache::new(8);
        let file = FileCacheKey::new(DeviceId::new(11), 7);
        let key = PageCacheKey::new(file, 3);
        let gate = Arc::new(Notify::new());
        let loads = Arc::new(AtomicUsize::new(0));

        // 1. Two concurrent callers on the same key issue a single backing read
        //    and receive the exact same Arc<SharedFrame>.
        let mut fut_a = core::pin::pin!(cache.get_or_load(key, || {
            let gate = Arc::clone(&gate);
            let loads = Arc::clone(&loads);
            async move {
                loads.fetch_add(1, Ordering::SeqCst);
                gate.notified().await;
                Ok::<_, ()>(Bytes::from_static(b"dedup-payload"))
            }
        }));
        let mut fut_b = core::pin::pin!(cache.get_or_load(key, || {
            let loads = Arc::clone(&loads);
            async move {
                loads.fetch_add(1, Ordering::SeqCst);
                Ok::<_, ()>(Bytes::from_static(b"duplicate-must-not-run"))
            }
        }));

        let mut cx = Context::from_waker(Waker::noop());
        assert!(fut_a.as_mut().poll(&mut cx).is_pending());
        assert!(fut_b.as_mut().poll(&mut cx).is_pending());
        assert_eq!(loads.load(Ordering::SeqCst), 1);
        assert_eq!(cache.stats().dedup_waits, 1);

        gate.notify_all();
        let frame_a = match fut_a.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(f)) => f,
            other => panic!("expected leader ready, got {other:?}"),
        };
        let frame_b = match fut_b.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(f)) => f,
            other => panic!("expected follower ready, got {other:?}"),
        };
        assert!(Arc::ptr_eq(&frame_a, &frame_b));
        assert_eq!(loads.load(Ordering::SeqCst), 1);

        // 2. Cancelling an in-flight leader wakes waiting followers so they can
        //    take over leadership without hanging.
        let key2 = PageCacheKey::new(file, 4);
        let gate2 = Arc::new(Notify::new());
        let mut leader = alloc::boxed::Box::pin(cache.get_or_load(key2, || {
            let gate2 = Arc::clone(&gate2);
            async move {
                gate2.notified().await;
                Ok::<_, ()>(Bytes::from_static(b"cancelled"))
            }
        }));
        let mut follower = core::pin::pin!(cache.get_or_load(key2, || async {
            Ok::<_, ()>(Bytes::from_static(b"takeover"))
        }));
        assert!(leader.as_mut().poll(&mut cx).is_pending());
        assert!(follower.as_mut().poll(&mut cx).is_pending());
        drop(leader);
        let taken = match follower.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(f)) => f,
            other => panic!("follower should take over after leader drop: {other:?}"),
        };
        let mut out = [0u8; 8];
        SharedPageObject::read_frame_slice(&taken, 0, &mut out);
        assert_eq!(&out, b"takeover");
    }

    #[test]
    fn write_and_truncate_invalidate_cached_and_in_flight_pages() {
        ensure_pool();
        let cache = FilePageCache::new(16);
        let file = FileCacheKey::new(DeviceId::new(12), 99);

        for p in 0..4u64 {
            let key = PageCacheKey::new(file, p);
            poll_ready(cache.get_or_load(key, || async move {
                Ok::<_, ()>(Bytes::from(vec![(p as u8) + 1; PhysFrame::SIZE]))
            }))
            .unwrap();
        }
        assert_eq!(cache.resident_pages(), 4);

        // Writing across pages 1..=2 invalidates only pages 1 and 2.
        let removed = cache.invalidate_range(file, PAGE_SIZE + 100, PAGE_SIZE);
        assert_eq!(removed, 2);
        assert!(cache.get(PageCacheKey::new(file, 0)).is_some());
        assert!(cache.get(PageCacheKey::new(file, 1)).is_none());
        assert!(cache.get(PageCacheKey::new(file, 2)).is_none());
        assert!(cache.get(PageCacheKey::new(file, 3)).is_some());

        // Truncating to 100 bytes drops page 0 (partial tail) and page 3 (past EOF).
        let trunc_removed = cache.truncate(file, 100);
        assert_eq!(trunc_removed, 2);
        assert_eq!(cache.resident_pages(), 0);

        // In-flight load invalidated mid-flight must NOT poison the cache.
        let gate = Arc::new(Notify::new());
        let key0 = PageCacheKey::new(file, 0);
        let mut inflight = core::pin::pin!(cache.get_or_load(key0, || {
            let gate = Arc::clone(&gate);
            async move {
                gate.notified().await;
                Ok::<_, ()>(Bytes::from_static(b"stale-v1"))
            }
        }));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(inflight.as_mut().poll(&mut cx).is_pending());
        cache.invalidate_range(file, 0, 16);
        gate.notify_all();
        let _returned = match inflight.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(f)) => f,
            other => panic!("expected in-flight load to finish, got {other:?}"),
        };
        assert!(
            cache.get(key0).is_none(),
            "stale in-flight load invalidated during I/O must not populate cache"
        );
    }

    #[test]
    fn bounded_lru_eviction_and_reclaim_prefer_unmapped_frames() {
        ensure_pool();
        let baseline = user_heap_stats().allocated_bytes;

        {
            let cache = FilePageCache::new(3);
            let file = FileCacheKey::new(DeviceId::new(13), 5);

            // Pin page 0 externally (simulating an active process mapping).
            let pinned0 = poll_ready(cache.get_or_load(PageCacheKey::new(file, 0), || async {
                Ok::<_, ()>(Bytes::from_static(b"p0"))
            }))
            .unwrap();
            let _ = poll_ready(cache.get_or_load(PageCacheKey::new(file, 1), || async {
                Ok::<_, ()>(Bytes::from_static(b"p1"))
            }))
            .unwrap();
            let _ = poll_ready(cache.get_or_load(PageCacheKey::new(file, 2), || async {
                Ok::<_, ()>(Bytes::from_static(b"p2"))
            }))
            .unwrap();
            assert_eq!(cache.resident_pages(), 3);

            // Inserting page 3 must evict unmapped page 1 (preferring strong_count == 1
            // over pinned page 0) so a real physical frame is immediately freed.
            let _ = poll_ready(cache.get_or_load(PageCacheKey::new(file, 3), || async {
                Ok::<_, ()>(Bytes::from_static(b"p3"))
            }))
            .unwrap();
            assert_eq!(cache.resident_pages(), 3);
            assert!(cache.get(PageCacheKey::new(file, 0)).is_some());
            assert!(cache.get(PageCacheKey::new(file, 1)).is_none());

            // Explicit reclamation under pressure frees unmapped pages first.
            let report = cache.reclaim_pages(2);
            assert_eq!(report.evicted_entries, 2);
            assert_eq!(report.freed_frames, 2);
            assert_eq!(cache.resident_pages(), 1);
            assert!(cache.get(PageCacheKey::new(file, 0)).is_some());

            drop(pinned0);
        }

        assert_eq!(user_heap_stats().allocated_bytes, baseline);
    }

    #[test]
    fn read_file_range_spans_multiple_pages_and_clamps_to_eof() {
        ensure_pool();
        let cache = FilePageCache::new(8);
        let file = FileCacheKey::new(DeviceId::new(14), 88);
        let mut backing = vec![0u8; PhysFrame::SIZE * 2 + 500];
        for (i, b) in backing.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let backing_ref = &backing;
        let data = poll_ready(cache.read_file_range(
            file,
            backing_ref.len() as u64,
            PAGE_SIZE - 64,
            PhysFrame::SIZE + 1000,
            |page_idx| async move {
                let start = (page_idx as usize) * PhysFrame::SIZE;
                let end = (start + PhysFrame::SIZE).min(backing_ref.len());
                Ok::<_, ()>(Bytes::copy_from_slice(&backing_ref[start..end]))
            },
        ))
        .unwrap();
        assert_eq!(
            data.as_ref(),
            &backing[(PhysFrame::SIZE - 64)..(PhysFrame::SIZE * 2 + 500)]
        );
        assert_eq!(cache.resident_pages(), 3);
    }
}
