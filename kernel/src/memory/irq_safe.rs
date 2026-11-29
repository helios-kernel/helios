//! The lock an interrupt handler is allowed to take.
//!
//! # Why the kernel's allocators need one
//!
//! Every allocator in this module is reached from two contexts that
//! share one processor: an ordinary task, and the interrupt handler
//! that preempts it. The handler really does allocate or free. A virtio
//! interrupt ends in [`crate::Notify::notify_all`] (or virtio's own
//! `Notify::notify_all`), and waking a listener calls `Waker::wake`,
//! whose `async_task` vtable frees the task when the wake drops the
//! last reference to a finished one.
//!
//! A plain spin lock cannot survive that. A task holding the heap lock
//! on processor N, interrupted on N by a handler that allocates, spins
//! on a word only it can clear; every other processor then stops behind
//! the same word at its next allocation. The guest goes silent on every
//! processor with no panic and no console line, which is what #206
//! recorded.
//!
//! # Concurrency contract
//!
//! One spin lock, nothing lock-free, and interrupts masked on the
//! holder's processor for exactly as long as the lock is held. The
//! guarded value is reachable only inside [`IrqSafeMutex::with`], so
//! neither half can be forgotten by a later edit. A guard never crosses
//! an `.await`: `with` takes a plain closure and there is no async
//! form.
//!
//! The two halves answer two different questions, and it matters which
//! is which:
//!
//! - The **spin lock** keeps other processors out. That is the same job
//!   it had before, and it is unchanged.
//! - The **local interrupt mask** keeps this processor's own interrupt
//!   handler from re-entering the lock the processor already holds.
//!   That is the deadlock in #206, and it is a purely local problem, so
//!   it takes a purely local remedy:
//!   [`helios_hal::critical_section::with_local_interrupts_masked`].
//!
//! An earlier version of this fix used `critical_section::with`, which
//! is correct but far too strong: this kernel's critical section is
//! machine-wide — [`helios_hal::critical_section::CriticalSectionState`]
//! holds one `owner` word for the whole machine — so every allocation
//! took a global lock on top of the spin lock and serialised against
//! every unrelated critical section in the tree. It measured 28–38%
//! slower on the allocation- and wake-heavy bench workloads. The local
//! mask fixes the same deadlock and adds no cross-processor
//! serialisation at all.
//!
//! A guarded region runs to completion on its processor and must stay
//! short: no `.await`, no wait on another processor, and no work that
//! is not the lock's own. Growing the kernel heap out of the user pool
//! is the case that shows why — the lend runs between two guarded
//! regions, never inside one.

use helios_hal::critical_section::with_local_interrupts_masked;
use spin::Mutex;

/// A spin lock whose guarded region runs with interrupts masked on the
/// processor that holds it.
///
/// See the module documentation for the contract. `T` is the state the
/// lock protects; the lock is only useful for state an interrupt
/// handler can reach, which in this kernel means the allocators and
/// their bookkeeping.
pub(crate) struct IrqSafeMutex<T> {
    value: Mutex<T>,
}

impl<T> IrqSafeMutex<T> {
    /// Wraps `value` in a lock no interrupt handler can deadlock on.
    pub(crate) const fn new(value: T) -> Self {
        Self {
            value: Mutex::new(value),
        }
    }

    /// Runs `act` with exclusive access to the guarded value, with other
    /// processors held off by the spin lock and this processor's
    /// interrupts masked.
    ///
    /// The mask goes outside the lock, not inside it: taking the lock
    /// first would leave a window in which an interrupt arrives with the
    /// lock already held, which is the deadlock itself.
    pub(crate) fn with<R>(&self, act: impl FnOnce(&mut T) -> R) -> R {
        with_local_interrupts_masked(|| act(&mut self.value.lock()))
    }
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicBool, Ordering};

    use super::IrqSafeMutex;
    use crate::test_support::test_interrupts_enabled;
    use helios_hal::critical_section::with_local_interrupts_masked;

    /// Nesting the mask is correct without a depth counter, and the
    /// guarded value stays reachable throughout.
    ///
    /// The inner `mask` finds interrupts already disabled, answers `false`,
    /// and its restore leaves them masked until the outermost restore
    /// re-enables them.
    #[test]
    fn a_masked_region_nests_and_returns() {
        let lock = IrqSafeMutex::new(1usize);
        assert!(
            test_interrupts_enabled(),
            "interrupts start enabled on the test processor"
        );

        let total = with_local_interrupts_masked(|| {
            assert!(!test_interrupts_enabled());
            let outer = lock.with(|value| {
                assert!(!test_interrupts_enabled());
                *value += 1;
                *value
            });
            assert!(
                !test_interrupts_enabled(),
                "inner lock release must not unmask an enclosing masked region"
            );
            let inner = with_local_interrupts_masked(|| {
                assert!(!test_interrupts_enabled());
                lock.with(|value| *value * 10)
            });
            assert!(
                !test_interrupts_enabled(),
                "nested masked region exit must leave the outer mask active"
            );
            outer + inner
        });

        assert!(
            test_interrupts_enabled(),
            "outermost masked region exit must re-enable interrupts"
        );
        assert_eq!(total, 2 + 20);
        lock.with(|value| {
            assert!(!test_interrupts_enabled());
            assert_eq!(*value, 2);
        });
        assert!(test_interrupts_enabled());
    }

    /// Both the interrupt mask and the spin lock are released when the
    /// guarded region unwinds, so a failing test cannot leave the
    /// processor masked or deadlock the lock.
    #[test]
    fn a_panicking_region_still_restores_the_mask() {
        let lock = IrqSafeMutex::new(0usize);
        assert!(
            test_interrupts_enabled(),
            "interrupts start enabled on the test processor"
        );
        let masked_while_locked = AtomicBool::new(false);
        let lock_held_inside = AtomicBool::new(false);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            lock.with(|value| {
                masked_while_locked.store(!test_interrupts_enabled(), Ordering::Relaxed);
                lock_held_inside.store(lock.value.is_locked(), Ordering::Relaxed);
                *value = 1;
                panic!("the guarded region failed");
            });
        }));
        assert!(outcome.is_err());
        assert!(
            masked_while_locked.load(Ordering::Relaxed),
            "interrupts must be masked while IrqSafeMutex::with runs"
        );
        assert!(
            lock_held_inside.load(Ordering::Relaxed),
            "the spin lock must be held while IrqSafeMutex::with runs"
        );
        assert!(
            test_interrupts_enabled(),
            "unwinding out of IrqSafeMutex::with must restore the interrupt mask"
        );
        assert!(
            lock.value.try_lock().is_some(),
            "unwinding out of IrqSafeMutex::with must release the spin lock"
        );

        lock.with(|value| *value += 1);
        lock.with(|value| assert_eq!(*value, 2));
        assert!(test_interrupts_enabled());
    }
}
