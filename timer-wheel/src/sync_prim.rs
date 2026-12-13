//! Atomic, interior-mutability, waker, and spin-lock primitives that compile
//! directly to `core`/`spin`/`atomic-waker` in production builds and switch to
//! `loom` under `--cfg loom` for exhaustive weak-memory-order model checking.

#[cfg(not(loom))]
pub(crate) use atomic_waker::AtomicWaker;
#[cfg(not(loom))]
pub(crate) use core::hint::spin_loop;
#[cfg(not(loom))]
pub(crate) use core::sync::atomic::{AtomicPtr, AtomicU8, Ordering};
#[cfg(not(loom))]
pub(crate) use spin::{Mutex as SpinMutex, MutexGuard as SpinMutexGuard};

#[cfg(loom)]
pub(crate) use loom::sync::MutexGuard as SpinMutexGuard;
#[cfg(loom)]
pub(crate) use loom::sync::atomic::{AtomicPtr, AtomicU8, Ordering};
#[cfg(loom)]
pub(crate) use loom::thread::yield_now as spin_loop;

/// Interior-mutable cell that compiles to [`core::cell::UnsafeCell`] in
/// production and [`loom::cell::UnsafeCell`] under `--cfg loom` so Loom tracks
/// causal access to node links, deadlines, and list placement.
#[cfg(not(loom))]
pub(crate) struct Cell<T>(core::cell::UnsafeCell<T>);

#[cfg(not(loom))]
impl<T> Cell<T> {
    pub(crate) const fn new(value: T) -> Self {
        Self(core::cell::UnsafeCell::new(value))
    }

    /// Runs `f` with exclusive access to the value inside `cell` without
    /// forming an intermediate reference to any enclosing struct.
    ///
    /// # Safety
    ///
    /// `cell` must be valid for reads and writes, properly aligned, and
    /// exclusively accessed for the duration of `f`.
    #[inline]
    pub(crate) unsafe fn with_mut_raw<R>(cell: *const Self, f: impl FnOnce(&mut T) -> R) -> R {
        // SAFETY: caller guarantees `cell` is valid and properly aligned;
        // `&raw const` avoids forming a reference to `Self`.
        let inner = unsafe { &raw const (*cell).0 };
        let ptr = core::cell::UnsafeCell::raw_get(inner);
        // SAFETY: caller guarantees exclusive access to `cell` for `f`.
        let value = unsafe { &mut *ptr };
        f(value)
    }
}

#[cfg(loom)]
pub(crate) struct Cell<T>(loom::cell::UnsafeCell<T>);

#[cfg(loom)]
impl<T> Cell<T> {
    pub(crate) fn new(value: T) -> Self {
        Self(loom::cell::UnsafeCell::new(value))
    }

    /// Runs `f` with Loom-checked exclusive access to the value inside `cell`.
    ///
    /// # Safety
    ///
    /// `cell` must be valid for reads and writes, properly aligned, and
    /// exclusively accessed for the duration of `f`.
    #[inline]
    pub(crate) unsafe fn with_mut_raw<R>(cell: *const Self, f: impl FnOnce(&mut T) -> R) -> R {
        // SAFETY: caller guarantees `cell` is valid and properly aligned.
        let inner = unsafe { &(*cell).0 };
        inner.with_mut(|ptr| {
            // SAFETY: `loom::cell::UnsafeCell::with_mut` verified exclusive access.
            let value = unsafe { &mut *ptr };
            f(value)
        })
    }
}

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
    pub(crate) fn lock(&self) -> SpinMutexGuard<'_, T> {
        self.inner.lock().expect("loom SpinMutex poisoned")
    }
}

/// Loom-instrumented counterpart of `atomic_waker::AtomicWaker` implementing
/// the identical 2-bit `WAITING`/`REGISTERING`/`WAKING` protocol and memory
/// orderings so Loom exhaustively checks races between waker registration and
/// timer firing.
#[cfg(loom)]
pub(crate) struct AtomicWaker {
    state: loom::sync::atomic::AtomicUsize,
    waker: loom::cell::UnsafeCell<Option<core::task::Waker>>,
}

#[cfg(loom)]
impl AtomicWaker {
    const WAITING: usize = 0;
    const REGISTERING: usize = 0b01;
    const WAKING: usize = 0b10;

    pub(crate) fn new() -> Self {
        Self {
            state: loom::sync::atomic::AtomicUsize::new(Self::WAITING),
            waker: loom::cell::UnsafeCell::new(None),
        }
    }

    pub(crate) fn register(&self, waker: &core::task::Waker) {
        match self
            .state
            .compare_exchange(
                Self::WAITING,
                Self::REGISTERING,
                Ordering::Acquire,
                Ordering::Acquire,
            )
            .unwrap_or_else(|actual| actual)
        {
            Self::WAITING => {
                self.waker.with_mut(|slot| {
                    // SAFETY: `REGISTERING` grants exclusive access to the waker slot.
                    let slot = unsafe { &mut *slot };
                    match slot {
                        Some(old) if old.will_wake(waker) => {}
                        _ => *slot = Some(waker.clone()),
                    }
                });

                match self.state.compare_exchange(
                    Self::REGISTERING,
                    Self::WAITING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {}
                    Err(actual) => {
                        debug_assert_eq!(actual, Self::REGISTERING | Self::WAKING);
                        let woken = self.waker.with_mut(|slot| {
                            // SAFETY: still exclusively held while `REGISTERING` is set.
                            let slot = unsafe { &mut *slot };
                            slot.take()
                        });
                        self.state.swap(Self::WAITING, Ordering::AcqRel);
                        if let Some(w) = woken {
                            w.wake();
                        }
                    }
                }
            }
            Self::WAKING => {
                waker.wake_by_ref();
            }
            state => {
                debug_assert!(
                    state == Self::REGISTERING || state == (Self::REGISTERING | Self::WAKING)
                );
            }
        }
    }

    pub(crate) fn take(&self) -> Option<core::task::Waker> {
        match self.state.fetch_or(Self::WAKING, Ordering::AcqRel) {
            Self::WAITING => {
                let waker = self.waker.with_mut(|slot| {
                    // SAFETY: `WAKING` acquired from `WAITING` grants exclusive access.
                    let slot = unsafe { &mut *slot };
                    slot.take()
                });
                self.state.fetch_and(!Self::WAKING, Ordering::Release);
                waker
            }
            state => {
                debug_assert!(
                    state == Self::REGISTERING
                        || state == (Self::REGISTERING | Self::WAKING)
                        || state == Self::WAKING
                );
                None
            }
        }
    }
}

// SAFETY: `AtomicWaker` synchronizes access to its `Waker` slot through its
// atomic state word, matching `atomic_waker::AtomicWaker`.
#[cfg(loom)]
unsafe impl Send for AtomicWaker {}

// SAFETY: as for `Send`.
#[cfg(loom)]
unsafe impl Sync for AtomicWaker {}
