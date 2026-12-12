use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll};
use helios_sync::{Notify, NotifyWaiter};

use crate::{ReadinessEpoch, SignalSet};

struct SignalFdInner {
    mask: AtomicU64,
    epoch: AtomicU64,
    notify: Notify,
}

/// Shared signal-descriptor filter (`signalfd(2)` / `fs/signalfd.c`).
///
/// A `signalfd` does not hold its own signal queue; it filters the calling
/// thread's and process's pending signal queues using its shared [`SignalSet`]
/// mask. Clones share the same mask and notification channel across `dup` and
/// `fork`.
///
/// # Concurrency contract
///
/// - All operations (`mask`, `set_mask`, `readiness_epoch`) are lock-free
///   atomics (`Acquire`/`Release`).
/// - Mask updates increment `epoch` and broadcast on the lock-free [`Notify`]
///   so blocked `read`/`poll`/`epoll` waiters re-evaluate readability against
///   the updated mask without losing wakeups.
#[derive(Clone)]
pub struct SignalFd {
    inner: Arc<SignalFdInner>,
}

impl SignalFd {
    /// Creates a new signal descriptor watching `mask`, stripping uncatchable
    /// signals (`SIGKILL`, `SIGSTOP`) per Linux `fs/signalfd.c`.
    pub fn new(mask: SignalSet) -> Self {
        Self {
            inner: Arc::new(SignalFdInner {
                mask: AtomicU64::new(mask.without_uncatchable().bits()),
                epoch: AtomicU64::new(0),
                notify: Notify::new(),
            }),
        }
    }

    pub fn mask(&self) -> SignalSet {
        SignalSet::from_bits(self.inner.mask.load(Ordering::Acquire))
    }

    /// Replaces the watched signal mask (stripping `SIGKILL` and `SIGSTOP`),
    /// advancing the readiness epoch and waking any waiters.
    pub fn set_mask(&self, mask: SignalSet) {
        self.inner
            .mask
            .store(mask.without_uncatchable().bits(), Ordering::Release);
        self.inner.epoch.fetch_add(1, Ordering::AcqRel);
        self.inner.notify.notify_all();
    }

    pub fn mask_epoch(&self) -> u64 {
        self.inner.epoch.load(Ordering::Acquire)
    }

    pub fn readiness_epoch(&self) -> ReadinessEpoch {
        ReadinessEpoch {
            read: self.mask_epoch(),
            write: 0,
        }
    }

    pub fn wait_state(&self) -> NotifyWaiter {
        self.inner.notify.waiter()
    }

    pub fn poll_changed(&self, cx: &mut Context<'_>, wait: &mut NotifyWaiter) -> Poll<()> {
        self.inner.notify.poll_notified(cx, wait)
    }
}

#[cfg(test)]
mod tests {
    use super::SignalFd;
    use crate::{Signal, SignalSet};

    #[test]
    fn strips_uncatchable_signals_and_shares_mask_across_clones() {
        let initial = SignalSet::EMPTY
            .with(Signal::SIGUSR1)
            .with(Signal::SIGKILL)
            .with(Signal::SIGSTOP);
        let sfd = SignalFd::new(initial);
        let dup = sfd.clone();
        assert!(sfd.mask().contains(Signal::SIGUSR1));
        assert!(!sfd.mask().contains(Signal::SIGKILL));
        assert!(!sfd.mask().contains(Signal::SIGSTOP));

        let e0 = sfd.mask_epoch();
        dup.set_mask(SignalSet::EMPTY.with(Signal::SIGUSR2).with(Signal::SIGKILL));
        assert!(!sfd.mask().contains(Signal::SIGUSR1));
        assert!(sfd.mask().contains(Signal::SIGUSR2));
        assert!(!sfd.mask().contains(Signal::SIGKILL));
        assert!(sfd.mask_epoch() > e0);
    }
}
