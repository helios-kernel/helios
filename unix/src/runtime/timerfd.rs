use alloc::sync::Arc;
use core::task::{Context, Poll};
use helios_sync::{Notify, NotifyWaiter};
use spin::Mutex;

use crate::ReadinessEpoch;

/// Clock domain backing a [`TimerFd`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerClock {
    /// Monotonic uptime clock (`CLOCK_MONOTONIC` / `CLOCK_BOOTTIME`).
    Monotonic,
    /// Wall-clock time since the Unix epoch (`CLOCK_REALTIME`).
    Realtime,
}

/// Armed deadline/remaining time and periodic interval of a [`TimerFd`], in
/// nanoseconds (`struct itimerspec`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimerSpec {
    pub value_ns: u64,
    pub interval_ns: u64,
}

struct TimerFdState {
    next_expiration_ns: Option<u64>,
    interval_ns: u64,
    ticks: u64,
    read_epoch: u64,
}

impl TimerFdState {
    fn advance(&mut self, now_ns: u64) {
        let Some(deadline) = self.next_expiration_ns else {
            return;
        };
        if now_ns < deadline {
            return;
        }
        if let Some(periods) = (now_ns - deadline)
            .checked_div(self.interval_ns)
            .map(|q| q.saturating_add(1))
        {
            self.ticks = self.ticks.saturating_add(periods);
            self.read_epoch = self.read_epoch.wrapping_add(periods);
            self.next_expiration_ns =
                Some(deadline.saturating_add(periods.saturating_mul(self.interval_ns)));
        } else {
            self.ticks = self.ticks.saturating_add(1);
            self.read_epoch = self.read_epoch.wrapping_add(1);
            self.next_expiration_ns = None;
        }
    }
}

/// Shared timer descriptor state (`timerfd_create(2)` / `fs/timerfd.c`).
///
/// Duplicating a descriptor clones the handle so all slots share the armed
/// expiration, interval, unread tick counter, and wakeup channel.
///
/// # Concurrency contract
///
/// - Every state transition acquires one bounded task-context `spin::Mutex`,
///   never held across `.await`.
/// - Reconfiguration (`settime`) broadcasts on the lock-free [`Notify`] after
///   dropping the spin lock so blocked `read`/`poll`/`epoll` waiters re-arm
///   against the updated deadline without losing wakeups.
#[derive(Clone)]
pub struct TimerFd {
    state: Arc<Mutex<TimerFdState>>,
    notify: Arc<Notify>,
    clock: TimerClock,
}

impl TimerFd {
    pub fn new(clock: TimerClock) -> Self {
        Self {
            state: Arc::new(Mutex::new(TimerFdState {
                next_expiration_ns: None,
                interval_ns: 0,
                ticks: 0,
                read_epoch: 0,
            })),
            notify: Arc::new(Notify::new()),
            clock,
        }
    }

    pub const fn clock(&self) -> TimerClock {
        self.clock
    }

    const fn now_for_clock(&self, now_mono_ns: u64, now_real_ns: u64) -> u64 {
        match self.clock {
            TimerClock::Monotonic => now_mono_ns,
            TimerClock::Realtime => now_real_ns,
        }
    }

    /// Returns the remaining time until the next expiration (or `0` if
    /// disarmed) and the configured periodic interval, matching Linux
    /// `timerfd_gettime(2)` (`fs/timerfd.c`).
    pub fn gettime(&self, now_mono_ns: u64, now_real_ns: u64) -> TimerSpec {
        let now = self.now_for_clock(now_mono_ns, now_real_ns);
        let mut state = self.state.lock();
        state.advance(now);
        TimerSpec {
            value_ns: state
                .next_expiration_ns
                .map_or(0, |deadline| deadline.saturating_sub(now)),
            interval_ns: state.interval_ns,
        }
    }

    /// Arms or disarms the timer and returns the previous remaining time and
    /// interval, matching Linux `timerfd_settime(2)` (`fs/timerfd.c`).
    ///
    /// Clears any previously accumulated unread expirations. If `abstime` is
    /// set and `spec.value_ns` is non-zero and already in the past, the timer
    /// expires immediately.
    pub fn settime(
        &self,
        spec: TimerSpec,
        abstime: bool,
        now_mono_ns: u64,
        now_real_ns: u64,
    ) -> TimerSpec {
        let now = self.now_for_clock(now_mono_ns, now_real_ns);
        let old = {
            let mut state = self.state.lock();
            state.advance(now);
            let old = TimerSpec {
                value_ns: state
                    .next_expiration_ns
                    .map_or(0, |deadline| deadline.saturating_sub(now)),
                interval_ns: state.interval_ns,
            };
            state.ticks = 0;
            state.interval_ns = spec.interval_ns;
            if spec.value_ns == 0 {
                state.next_expiration_ns = None;
            } else {
                let target = if abstime {
                    spec.value_ns
                } else {
                    now.saturating_add(spec.value_ns)
                };
                state.next_expiration_ns = Some(target);
                state.advance(now);
            }
            old
        };
        self.notify.notify_all();
        old
    }

    /// Consumes and returns the accumulated expiration count if at least one
    /// expiration has occurred by `(now_mono_ns, now_real_ns)`.
    pub fn try_read(&self, now_mono_ns: u64, now_real_ns: u64) -> Option<u64> {
        let now = self.now_for_clock(now_mono_ns, now_real_ns);
        let mut state = self.state.lock();
        state.advance(now);
        if state.ticks == 0 {
            return None;
        }
        Some(core::mem::take(&mut state.ticks))
    }

    /// Whether at least one unread expiration is available at
    /// `(now_mono_ns, now_real_ns)`.
    pub fn is_readable(&self, now_mono_ns: u64, now_real_ns: u64) -> bool {
        let now = self.now_for_clock(now_mono_ns, now_real_ns);
        let mut state = self.state.lock();
        state.advance(now);
        state.ticks > 0
    }

    /// Monotonic readiness epoch updated whenever new expirations occur, for
    /// `EPOLLET` edge detection.
    pub fn readiness_epoch_at(&self, now_mono_ns: u64, now_real_ns: u64) -> ReadinessEpoch {
        let now = self.now_for_clock(now_mono_ns, now_real_ns);
        let mut state = self.state.lock();
        state.advance(now);
        ReadinessEpoch {
            read: state.read_epoch,
            write: 0,
        }
    }

    /// Last observed readiness epoch without advancing against a clock.
    pub fn readiness_epoch(&self) -> ReadinessEpoch {
        ReadinessEpoch {
            read: self.state.lock().read_epoch,
            write: 0,
        }
    }

    /// Returns the next monotonic deadline (in nanoseconds) at which this
    /// timer will become readable, or `None` if disarmed and no expirations
    /// are pending.
    pub fn next_monotonic_deadline(&self, now_mono_ns: u64, now_real_ns: u64) -> Option<u64> {
        let now = self.now_for_clock(now_mono_ns, now_real_ns);
        let mut state = self.state.lock();
        state.advance(now);
        if state.ticks > 0 {
            return Some(now_mono_ns);
        }
        let deadline = state.next_expiration_ns?;
        match self.clock {
            TimerClock::Monotonic => Some(deadline),
            TimerClock::Realtime => {
                Some(now_mono_ns.saturating_add(deadline.saturating_sub(now_real_ns)))
            }
        }
    }

    pub fn wait_state(&self) -> NotifyWaiter {
        self.notify.waiter()
    }

    pub fn poll_changed(&self, cx: &mut Context<'_>, wait: &mut NotifyWaiter) -> Poll<()> {
        self.notify.poll_notified(cx, wait)
    }
}

#[cfg(test)]
mod tests {
    use super::{TimerClock, TimerFd, TimerSpec};

    #[test]
    fn oneshot_relative_expires_once_and_disarms() {
        let timer = TimerFd::new(TimerClock::Monotonic);
        assert!(!timer.is_readable(100, 1_000));
        assert_eq!(timer.next_monotonic_deadline(100, 1_000), None);

        let old = timer.settime(
            TimerSpec {
                value_ns: 50,
                interval_ns: 0,
            },
            false,
            100,
            1_000,
        );
        assert_eq!(old, TimerSpec::default());
        assert_eq!(timer.next_monotonic_deadline(100, 1_000), Some(150));
        assert_eq!(
            timer.gettime(120, 1_020),
            TimerSpec {
                value_ns: 30,
                interval_ns: 0,
            }
        );
        assert!(!timer.is_readable(149, 1_049));
        assert!(timer.is_readable(150, 1_050));
        assert_eq!(timer.try_read(150, 1_050), Some(1));
        assert_eq!(timer.try_read(200, 1_100), None);
        assert_eq!(timer.gettime(200, 1_100), TimerSpec::default());
    }

    #[test]
    fn periodic_accumulates_missed_expirations_and_advances_epoch() {
        let timer = TimerFd::new(TimerClock::Monotonic);
        timer.settime(
            TimerSpec {
                value_ns: 100,
                interval_ns: 25,
            },
            false,
            1_000,
            0,
        );
        let e0 = timer.readiness_epoch_at(1_050, 0);
        assert!(!timer.is_readable(1_050, 0));

        // At t = 1_160: expired at 1_100, 1_125, 1_150 -> 3 ticks, next at 1_175.
        let e1 = timer.readiness_epoch_at(1_160, 0);
        assert!(e1.read > e0.read);
        assert_eq!(
            timer.gettime(1_160, 0),
            TimerSpec {
                value_ns: 15,
                interval_ns: 25,
            }
        );
        assert_eq!(timer.try_read(1_160, 0), Some(3));
        assert_eq!(timer.try_read(1_174, 0), None);
        assert_eq!(timer.try_read(1_175, 0), Some(1));
    }

    #[test]
    fn abstime_in_past_fires_immediately_and_disarm_clears_ticks() {
        let timer = TimerFd::new(TimerClock::Realtime);
        timer.settime(
            TimerSpec {
                value_ns: 500,
                interval_ns: 0,
            },
            true,
            100,
            1_000,
        );
        assert!(timer.is_readable(100, 1_000));
        // Disarming clears accumulated unread ticks.
        let old = timer.settime(TimerSpec::default(), false, 100, 1_000);
        assert_eq!(old, TimerSpec::default());
        assert!(!timer.is_readable(100, 1_000));
        assert_eq!(timer.try_read(100, 1_000), None);
    }
}
