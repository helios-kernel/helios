//! Atomic, mutex, and `Arc` primitives that compile directly to `core`/`alloc`/`spin`
//! in production builds and switch to `loom` under `--cfg loom` for exhaustive
//! weak-memory-order model checking.

#[cfg(not(loom))]
pub(crate) use alloc::sync::Arc;
#[cfg(not(loom))]
pub(crate) use core::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence,
};
#[cfg(loom)]
pub(crate) use loom::sync::Arc;
#[cfg(loom)]
pub(crate) use loom::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence,
};
#[cfg(not(loom))]
pub(crate) use spin::Mutex as SpinMutex;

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

#[cfg(not(loom))]
#[inline]
pub(crate) fn spin_loop_hint() {
    core::hint::spin_loop();
}

#[cfg(loom)]
#[inline]
pub(crate) fn spin_loop_hint() {
    loom::thread::yield_now();
}
