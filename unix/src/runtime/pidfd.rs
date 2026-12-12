use alloc::sync::Arc;
use core::num::NonZeroU32;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::task::{Context, Poll};
use helios_sync::{Notify, NotifyWaiter};

use crate::ReadinessEpoch;

static NEXT_PIDFD_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

struct PidFdInner {
    pid: NonZeroU32,
    instance_id: u64,
    namespace_id: u64,
    exited: AtomicBool,
    epoch: AtomicU64,
    notify: Notify,
}

/// Shared handle to a specific process instance (`pidfd_open(2)`,
/// `CLONE_PIDFD`, `kernel/pid.c`).
///
/// Each [`PidFd`] binds to a unique `(namespace_id, instance_id)` pair in
/// addition to the container-local PID, so PID reuse after the target exits
/// and is reaped never aliases a newer process, and a handle from one
/// container can never target a process in another container.
///
/// # Concurrency contract
///
/// - All state reads and transitions (`is_exited`, `mark_exited`,
///   `readiness_epoch`) are lock-free atomics (`Acquire`/`Release`).
/// - [`Self::mark_exited`] performs a single atomic swap and broadcasts on the
///   lock-free [`Notify`] when transitioning from live to exited, waking all
///   `poll`/`epoll` waiters immediately.
#[derive(Clone)]
pub struct PidFd {
    inner: Arc<PidFdInner>,
}

impl PidFd {
    /// Creates a live process handle bound to `pid` inside `namespace_id`.
    pub fn new(pid: NonZeroU32, namespace_id: u64) -> Self {
        let instance_id = NEXT_PIDFD_INSTANCE_ID.fetch_add(1, Ordering::Relaxed);
        Self {
            inner: Arc::new(PidFdInner {
                pid,
                instance_id,
                namespace_id,
                exited: AtomicBool::new(false),
                epoch: AtomicU64::new(0),
                notify: Notify::new(),
            }),
        }
    }

    pub fn pid(&self) -> NonZeroU32 {
        self.inner.pid
    }

    pub fn instance_id(&self) -> u64 {
        self.inner.instance_id
    }

    pub fn namespace_id(&self) -> u64 {
        self.inner.namespace_id
    }

    /// True once the referenced process has exited (whether zombie or reaped).
    pub fn is_exited(&self) -> bool {
        self.inner.exited.load(Ordering::Acquire)
    }

    /// Transitions the referenced process to exited and wakes all waiters.
    pub fn mark_exited(&self) {
        if !self.inner.exited.swap(true, Ordering::AcqRel) {
            self.inner.epoch.fetch_add(1, Ordering::AcqRel);
            self.inner.notify.notify_all();
        }
    }

    pub fn readiness_epoch(&self) -> ReadinessEpoch {
        ReadinessEpoch {
            read: self.inner.epoch.load(Ordering::Acquire),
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
    use super::PidFd;
    use core::num::NonZeroU32;
    use core::task::{Context, Poll, Waker};

    #[test]
    fn exit_transitions_once_wakes_waiter_and_isolates_instances() {
        let pid = NonZeroU32::new(42).unwrap();
        let first = PidFd::new(pid, 1);
        let second = PidFd::new(pid, 1);
        assert_ne!(first.instance_id(), second.instance_id());
        assert!(!first.is_exited());

        let mut wait = first.wait_state();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert_eq!(first.poll_changed(&mut cx, &mut wait), Poll::Pending);

        first.mark_exited();
        assert!(first.is_exited());
        assert!(!second.is_exited());
        assert_eq!(first.readiness_epoch().read, 1);
        assert_eq!(first.poll_changed(&mut cx, &mut wait), Poll::Ready(()));

        // Idempotent second mark_exited does not advance epoch again.
        first.mark_exited();
        assert_eq!(first.readiness_epoch().read, 1);
    }
}
