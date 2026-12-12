//! Atomic, interior-mutability, and spin-lock primitives that compile directly
//! to `core`/`spin` in production builds and switch to `loom` under
//! `--cfg loom` for exhaustive weak-memory-order model checking.

#[cfg(not(loom))]
pub(crate) use core::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU8, AtomicU64, AtomicUsize, Ordering,
};
#[cfg(loom)]
pub(crate) use loom::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU8, AtomicU64, AtomicUsize, Ordering,
};

#[cfg(not(loom))]
pub(crate) use spin::Mutex as SpinMutex;

// `triomphe::Arc::drop_inner` synchronizes via `atomic::fence(Acquire)`, which
// LLVM ThreadSanitizer does not model (`rust-lang/rust#39608`), producing a
// false-positive race on final deallocation. Under `--cfg tsan` use
// `alloc::sync::Arc` (whose `Drop` uses a TSan-aware `Acquire` load) so TSan
// verifies `ByteChannel` without suppressions.
#[cfg(tsan)]
pub(crate) use alloc::sync::Arc as ChannelArc;
#[cfg(not(tsan))]
pub(crate) use triomphe::Arc as ChannelArc;

#[cfg(loom)]
pub(crate) struct SpinMutex<T> {
    inner: loom::sync::Mutex<T>,
}

#[cfg(loom)]
impl<T> SpinMutex<T> {
    pub(crate) fn new(value: T) -> Self {
        Self {
            inner: loom::sync::Mutex::new(value),
        }
    }

    #[inline]
    pub(crate) fn lock(&self) -> loom::sync::MutexGuard<'_, T> {
        self.inner.lock().expect("loom SpinMutex poisoned")
    }
}

#[cfg(not(loom))]
#[inline]
pub(crate) fn atomic_u64_get_mut(atomic: &mut AtomicU64) -> u64 {
    *atomic.get_mut()
}

#[cfg(loom)]
#[inline]
pub(crate) fn atomic_u64_get_mut(atomic: &mut AtomicU64) -> u64 {
    atomic.with_mut(|value| *value)
}

#[cfg(not(loom))]
#[inline]
pub(crate) fn atomic_usize_get_mut(atomic: &mut AtomicUsize) -> usize {
    *atomic.get_mut()
}

#[cfg(loom)]
#[inline]
pub(crate) fn atomic_usize_get_mut(atomic: &mut AtomicUsize) -> usize {
    atomic.with_mut(|value| *value)
}

#[cfg(not(loom))]
#[inline]
pub(crate) fn atomic_ptr_get_mut<T>(atomic: &mut AtomicPtr<T>) -> *mut T {
    *atomic.get_mut()
}

#[cfg(loom)]
#[inline]
pub(crate) fn atomic_ptr_get_mut<T>(atomic: &mut AtomicPtr<T>) -> *mut T {
    atomic.with_mut(|value| *value)
}
