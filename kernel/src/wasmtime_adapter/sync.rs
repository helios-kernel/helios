use core::hint::spin_loop;
use core::sync::atomic::{AtomicUsize, Ordering};

const MUTEX_UNLOCKED: usize = 0;
const MUTEX_LOCKED: usize = 1;
const RWLOCK_WRITER: usize = usize::MAX;
/// Maximum concurrent reader count: one below [`RWLOCK_WRITER`] so incrementing
/// the reader count can never wrap into the writer sentinel.
const RWLOCK_MAX_READERS: usize = RWLOCK_WRITER - 1;

/// Iteration cap for adapter synchronisation primitives.
///
/// Genuine contention on these locks is single-digit-microsecond
/// territory because callers do nothing but flip a flag and continue.
/// A spin that stretches into seconds is always a bug — typically a
/// PTE / cache-coherence mismatch under the custom virtual-memory
/// path or a deadlock in upper-layer runtime code. Crashing with a
/// clear panic is strictly better than the silent 4-core CPU burn the
/// previous unbounded-spin form produced; AGENTS §3 demands explicit
/// failure over silent deadlock.
///
/// At 4 GHz, 1 << 32 iterations is ~1 second of pure-CPU work; the
/// real-world ceiling on contention is microseconds, so this cap is
/// six orders of magnitude beyond the legitimate range.
const SYNC_SPIN_LIMIT: u64 = 1u64 << 32;

#[cold]
#[inline(never)]
fn sync_deadlock(primitive: &'static str) -> ! {
    panic!("runtime adapter {primitive} spin lock exceeded SYNC_SPIN_LIMIT — deadlock detected");
}

/// Borrows Wasmtime's lock storage slot as an [`AtomicUsize`].
///
/// # Safety
///
/// `storage` must be non-null, aligned to `align_of::<AtomicUsize>()`, and
/// point to live lock storage for at least `'a` where all concurrent accesses
/// are atomic.
#[inline]
unsafe fn atomic_from_storage<'a>(storage: *mut usize) -> &'a AtomicUsize {
    assert!(
        !storage.is_null() && storage.is_aligned(),
        "wasmtime sync primitive received null or misaligned lock storage pointer {storage:p}"
    );
    // SAFETY: caller guarantees `storage` points to live lock storage for `'a`
    // where all concurrent accesses are atomic, and we checked non-null and
    // alignment above. `AtomicUsize` shares the layout of `usize`.
    unsafe { AtomicUsize::from_ptr(storage) }
}

/// Acquires the mutex backed by `lock`.
///
/// # Safety
///
/// `lock` must be a valid, aligned pointer to Wasmtime's lock storage word
/// for the duration of this call.
#[cfg_attr(
    all(target_os = "none", feature = "wasmtime-bare-metal"),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn wasmtime_sync_lock_acquire(lock: *mut usize) {
    // SAFETY: caller guarantees `lock` points to valid, aligned lock storage
    // for the duration of this call.
    let lock = unsafe { atomic_from_storage(lock) };
    let mut iterations = 0u64;
    while lock
        .compare_exchange(
            MUTEX_UNLOCKED,
            MUTEX_LOCKED,
            Ordering::Acquire,
            Ordering::Relaxed,
        )
        .is_err()
    {
        iterations += 1;
        if iterations >= SYNC_SPIN_LIMIT {
            sync_deadlock("mutex");
        }
        spin_loop();
    }
}

/// Releases the mutex backed by `lock`.
///
/// # Safety
///
/// `lock` must be a valid, aligned pointer to Wasmtime's lock storage word
/// previously acquired via [`wasmtime_sync_lock_acquire`].
#[cfg_attr(
    all(target_os = "none", feature = "wasmtime-bare-metal"),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn wasmtime_sync_lock_release(lock: *mut usize) {
    // SAFETY: caller guarantees `lock` points to valid, aligned lock storage
    // for the duration of this call.
    let lock = unsafe { atomic_from_storage(lock) };
    debug_assert_eq!(
        lock.load(Ordering::Relaxed),
        MUTEX_LOCKED,
        "wasmtime mutex released while not locked"
    );
    lock.store(MUTEX_UNLOCKED, Ordering::Release);
}

/// Releases any resources associated with the mutex at `_lock`.
///
/// # Safety
///
/// `_lock` must point to lock storage that is no longer in use.
#[cfg_attr(
    all(target_os = "none", feature = "wasmtime-bare-metal"),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn wasmtime_sync_lock_free(_lock: *mut usize) {}

/// Acquires a shared read lock on the rwlock backed by `lock`.
///
/// # Safety
///
/// `lock` must be a valid, aligned pointer to Wasmtime's rwlock storage word
/// for the duration of this call.
#[cfg_attr(
    all(target_os = "none", feature = "wasmtime-bare-metal"),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn wasmtime_sync_rwlock_read(lock: *mut usize) {
    // SAFETY: caller guarantees `lock` points to valid, aligned lock storage
    // for the duration of this call.
    let lock = unsafe { atomic_from_storage(lock) };
    let mut iterations = 0u64;
    loop {
        let state = lock.load(Ordering::Acquire);
        if state < RWLOCK_MAX_READERS
            && lock
                .compare_exchange_weak(state, state + 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
        {
            return;
        }
        iterations += 1;
        if iterations >= SYNC_SPIN_LIMIT {
            sync_deadlock("rwlock-read");
        }
        spin_loop();
    }
}

/// Releases a shared read lock on the rwlock backed by `lock`.
///
/// # Safety
///
/// `lock` must be a valid, aligned pointer to Wasmtime's rwlock storage word
/// previously acquired via [`wasmtime_sync_rwlock_read`].
#[cfg_attr(
    all(target_os = "none", feature = "wasmtime-bare-metal"),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn wasmtime_sync_rwlock_read_release(lock: *mut usize) {
    // SAFETY: caller guarantees `lock` points to valid, aligned lock storage
    // for the duration of this call.
    let lock = unsafe { atomic_from_storage(lock) };
    let previous = lock.fetch_sub(1, Ordering::Release);
    debug_assert!(
        previous > 0 && previous != RWLOCK_WRITER,
        "wasmtime rwlock read-released from invalid state {previous}"
    );
}

/// Acquires an exclusive write lock on the rwlock backed by `lock`.
///
/// # Safety
///
/// `lock` must be a valid, aligned pointer to Wasmtime's rwlock storage word
/// for the duration of this call.
#[cfg_attr(
    all(target_os = "none", feature = "wasmtime-bare-metal"),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn wasmtime_sync_rwlock_write(lock: *mut usize) {
    // SAFETY: caller guarantees `lock` points to valid, aligned lock storage
    // for the duration of this call.
    let lock = unsafe { atomic_from_storage(lock) };
    let mut iterations = 0u64;
    while lock
        .compare_exchange(0, RWLOCK_WRITER, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        iterations += 1;
        if iterations >= SYNC_SPIN_LIMIT {
            sync_deadlock("rwlock-write");
        }
        spin_loop();
    }
}

/// Releases an exclusive write lock on the rwlock backed by `lock`.
///
/// # Safety
///
/// `lock` must be a valid, aligned pointer to Wasmtime's rwlock storage word
/// previously acquired via [`wasmtime_sync_rwlock_write`].
#[cfg_attr(
    all(target_os = "none", feature = "wasmtime-bare-metal"),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn wasmtime_sync_rwlock_write_release(lock: *mut usize) {
    // SAFETY: caller guarantees `lock` points to valid, aligned lock storage
    // for the duration of this call.
    let lock = unsafe { atomic_from_storage(lock) };
    debug_assert_eq!(
        lock.load(Ordering::Relaxed),
        RWLOCK_WRITER,
        "wasmtime rwlock write-released while not write-locked"
    );
    lock.store(0, Ordering::Release);
}

/// Releases any resources associated with the rwlock at `_lock`.
///
/// # Safety
///
/// `_lock` must point to rwlock storage that is no longer in use.
#[cfg_attr(
    all(target_os = "none", feature = "wasmtime-bare-metal"),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn wasmtime_sync_rwlock_free(_lock: *mut usize) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutex_acquire_and_release_round_trip() {
        let mut storage: usize = MUTEX_UNLOCKED;
        // SAFETY: `storage` is valid, aligned, and lives for the duration of the call.
        unsafe { wasmtime_sync_lock_acquire(&raw mut storage) };
        assert_eq!(storage, MUTEX_LOCKED);
        // SAFETY: `storage` is valid, aligned, and currently locked.
        unsafe { wasmtime_sync_lock_release(&raw mut storage) };
        assert_eq!(storage, MUTEX_UNLOCKED);
        // SAFETY: `storage` is no longer locked.
        unsafe { wasmtime_sync_lock_free(&raw mut storage) };
    }

    #[test]
    fn rwlock_multiple_readers_and_writer_round_trip() {
        let mut storage: usize = 0;
        // SAFETY: `storage` is valid, aligned, and lives for each call.
        unsafe { wasmtime_sync_rwlock_read(&raw mut storage) };
        // SAFETY: `storage` is valid, aligned, and lives for each call.
        unsafe { wasmtime_sync_rwlock_read(&raw mut storage) };
        assert_eq!(storage, 2);
        // SAFETY: `storage` holds two active readers.
        unsafe { wasmtime_sync_rwlock_read_release(&raw mut storage) };
        assert_eq!(storage, 1);
        // SAFETY: `storage` holds one active reader.
        unsafe { wasmtime_sync_rwlock_read_release(&raw mut storage) };
        assert_eq!(storage, 0);

        // SAFETY: `storage` is unlocked and ready for exclusive acquisition.
        unsafe { wasmtime_sync_rwlock_write(&raw mut storage) };
        assert_eq!(storage, RWLOCK_WRITER);
        // SAFETY: `storage` holds the exclusive write lock.
        unsafe { wasmtime_sync_rwlock_write_release(&raw mut storage) };
        assert_eq!(storage, 0);
        // SAFETY: `storage` is unlocked.
        unsafe { wasmtime_sync_rwlock_free(&raw mut storage) };
    }

    #[test]
    #[should_panic(expected = "null or misaligned")]
    fn null_lock_storage_panics_instead_of_ub() {
        // SAFETY: intentionally testing null-pointer rejection at the helper boundary.
        let _ = unsafe { atomic_from_storage(core::ptr::null_mut()) };
    }

    #[test]
    #[should_panic(expected = "null or misaligned")]
    fn misaligned_lock_storage_panics_instead_of_ub() {
        let mut words = [0usize; 2];
        let misaligned = words
            .as_mut_ptr()
            .cast::<u8>()
            .wrapping_add(1)
            .cast::<usize>();
        // SAFETY: intentionally testing misaligned-pointer rejection at the helper boundary.
        let _ = unsafe { atomic_from_storage(misaligned) };
    }

    #[test]
    fn rwlock_max_readers_leaves_headroom_below_writer_sentinel() {
        const {
            assert!(RWLOCK_MAX_READERS == RWLOCK_WRITER - 1);
            assert!(RWLOCK_MAX_READERS < RWLOCK_WRITER);
        }
    }
}
