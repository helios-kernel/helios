//! Shared user-memory pool for swap unit tests.
//!
//! `install_user_memory_pool` installs one process-global pool; tests that
//! allocate frames from it or inspect `user_heap_stats()` serialise through
//! [`serialise`] so they work under both `cargo test` and `cargo nextest`.

use alloc::alloc::{Layout, alloc_zeroed};
use std::sync::{Mutex, MutexGuard, Once};

use super::store::SLAB_BYTES;
use crate::memory::{
    UserMemoryPool, install_user_memory_pool, installed_user_memory_pool, user_heap_stats,
};

/// 8 MiB (2048 frames, 2 MiB-aligned): large enough for multi-slab 2 MiB store
/// tests, batch-detach, compaction, writeback, and balloon free-page reporting
/// tests while keeping host test RSS small.
pub(super) const POOL_BYTES: usize = 8 * 1024 * 1024;

/// Takes a turn on the shared test user-memory pool, installing it on first
/// use.
pub(super) fn serialise() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    static POOL: Once = Once::new();
    let guard = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    POOL.call_once(|| {
        if installed_user_memory_pool().is_none() {
            let layout = Layout::from_size_align(POOL_BYTES, SLAB_BYTES).expect("pool layout");
            // SAFETY: `layout` has non-zero size and page alignment; leaked
            // for the life of the test process so `&'static UserMemoryPool`
            // remains valid.
            let base = unsafe { alloc_zeroed(layout) } as usize;
            assert!(base != 0, "pool backing allocation failed");
            install_user_memory_pool(UserMemoryPool::single_node(1, &[(base, base + POOL_BYTES)]));
        }
    });
    guard
}

pub(super) fn allocated_bytes() -> usize {
    user_heap_stats().allocated_bytes
}
