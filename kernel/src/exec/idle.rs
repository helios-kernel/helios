//! Per-processor idle state and the haltpoll handshake behind
//! [`Executor::park_until_work`](crate::exec::Executor::park_until_work).
//!
//! A processor whose run loop found nothing to do publishes
//! [`IdleState::Polling`] and spins on its ready queues and its timer
//! for a bounded, adaptive window before it parks; a wake that lands
//! inside the window costs neither an IPI nor a halt exit. A scheduler
//! that queues work for another processor sends `wake_processor` only
//! when it transitions that processor from [`IdleState::Parked`] to
//! [`IdleState::Waking`] — a `Polling` or `Running` one observes the
//! ready count itself, and a `Waking` one already has an IPI in flight.
//!
//! # Correctness and backend contract
//!
//! Leaving the poll window, the parker takes a
//! [`LocalInterruptsMasked`](helios_hal::critical_section::LocalInterruptsMasked)
//! guard *before* it increments `parked_count`, publishes
//! [`IdleState::Parked`], re-tests every wake source (ready queues, root
//! future, timer deadline, departure and freeze requests), arms its published
//! timer deadline, and hands that guard into
//! [`Cpu::park_current`](helios_hal::cpu::Cpu::park_current). That single
//! interrupt-masked step covers both local and remote wakes:
//!
//! - **Local wakes (interrupt context on the parking processor).** Any
//!   interrupt taken before the mask runs to completion before the final
//!   re-test, so any task it queued (local or global), root-future
//!   notification it published, or sleep deadline it reached is observed by
//!   the re-test and the processor returns without halting. Any interrupt
//!   raised after the mask cannot run before the halt; it stays pending in
//!   the interrupt controller and ends the halt immediately.
//! - **Remote wakes (another processor).** The parker increments
//!   `parked_count`, stores `Parked`, then loads the ready counts and wake
//!   flags; the sender publishes its work, checks `parked_count`, then CASes
//!   `Parked -> Waking` and decrements `parked_count`; all accesses are
//!   `SeqCst`. In the single total order, if the parker's re-test saw nothing
//!   ready it precedes the sender's publish, so the parker's `parked_count`
//!   increment and `Parked` store precede the sender's loads and either this
//!   sender claims `Parked -> Waking` and calls `wake_processor` or another
//!   sender already did. If the sender saw zero parked processors or failed
//!   the CAS on `Polling`/`Running`, its publish precedes the parker's store
//!   and the parker's re-test sees it. No wake is lost.
//! - **Backend `park_current` / `wake_processor` contract.** Every bare-metal
//!   backend (`x86/src/lib.rs`, `aarch64/src/lib.rs`, `riscv/src/lib.rs`)
//!   pairs `wake_processor` with a per-processor `wake_pending` latch set
//!   before sending the wake IPI, and implements `park_current(masked)` with
//!   interrupts already masked by the caller: it consumes `wake_pending`
//!   under the mask, halts only when the latch was clear, and restores the
//!   interrupt mask on exit so any pending interrupt that ended the halt is
//!   delivered (`sti; hlt` on x86-64; `wfi` under masked `PSTATE.I` on
//!   AArch64 and cleared `sstatus.SIE` on RISC-V, then dropping `masked`).

use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use core::time::Duration;

/// The longest an idle processor spends polling before it parks.
///
/// These are the Linux `cpuidle-haltpoll` defaults: the window starts
/// at zero — no polling until a short park has been observed — grows
/// from [`IDLE_POLL_GROW_START`] by [`IDLE_POLL_GROW`] per short park
/// up to this cap, and is divided by [`IDLE_POLL_SHRINK`] per park
/// that ran longer than the cap.
pub(crate) const IDLE_POLL_MAX: Duration = Duration::from_micros(200);

/// The poll window a processor earns from its first short park.
pub(crate) const IDLE_POLL_GROW_START: Duration = Duration::from_micros(50);

/// Per-short-park multiplier of the poll window.
pub(crate) const IDLE_POLL_GROW: u64 = 2;

/// Per-long-park divisor of the poll window.
pub(crate) const IDLE_POLL_SHRINK: u64 = 2;

/// What one processor's run loop is doing about work, published for
/// every other processor that might queue some for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum IdleState {
    /// In `run_until_stalled` or a task; drains its queues itself.
    Running = 0,
    /// Out of work, spinning on the ready counts before parking.
    Polling = 1,
    /// Inside `park_current`; only an interrupt or a wake IPI frees it.
    Parked = 2,
    /// A sender has claimed the wake for this parked processor and is
    /// sending its IPI; later senders skip it until the owner returns to
    /// `Running`.
    Waking = 3,
}

impl IdleState {
    fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::Running,
            1 => Self::Polling,
            2 => Self::Parked,
            3 => Self::Waking,
            _ => panic!("idle state {value} was never published"),
        }
    }
}

/// One processor's idle state, read by every processor that queues work
/// for it, written by the owner on idle transitions, and CASed from
/// `Parked` to `Waking` by the one sender that claims its wake. Lives in
/// its own cache line inside `ExecutorGroup` (`CachePadded`).
pub(crate) struct ProcessorIdle {
    state: AtomicU8,
    /// The owner's adaptive poll window in timer ticks; zero means
    /// "park without polling" and is the start state and the shrink
    /// floor.
    poll_limit_ticks: AtomicU64,
}

impl ProcessorIdle {
    pub(crate) const fn new() -> Self {
        Self {
            state: AtomicU8::new(IdleState::Running as u8),
            poll_limit_ticks: AtomicU64::new(0),
        }
    }

    /// The published state. `SeqCst`: this load is the sender half of
    /// the handshake in the module docs.
    pub(crate) fn state(&self) -> IdleState {
        IdleState::from_u8(self.state.load(Ordering::SeqCst))
    }

    /// Publishes a state transition. `SeqCst`: this store is the
    /// parker half of the handshake in the module docs. Owner-only.
    pub(crate) fn store(&self, state: IdleState) {
        self.state.store(state as u8, Ordering::SeqCst);
    }

    /// Claims a wake IPI for this processor if it is currently [`IdleState::Parked`],
    /// transitioning it to [`IdleState::Waking`] so at most one sender emits
    /// the IPI per park.
    pub(crate) fn claim_wake(&self) -> bool {
        self.state
            .compare_exchange(
                IdleState::Parked as u8,
                IdleState::Waking as u8,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
    }

    /// Returns this processor to [`IdleState::Running`] on leaving a park,
    /// reporting whether it was still [`IdleState::Parked`] (no sender had
    /// claimed its wake).
    pub(crate) fn leave_park(&self) -> bool {
        self.state.swap(IdleState::Running as u8, Ordering::SeqCst) == IdleState::Parked as u8
    }

    /// The owner's current poll window in timer ticks.
    pub(crate) fn poll_limit_ticks(&self) -> u64 {
        self.poll_limit_ticks.load(Ordering::Relaxed)
    }

    fn set_poll_limit_ticks(&self, limit: u64) {
        self.poll_limit_ticks.store(limit, Ordering::Relaxed);
    }

    /// The haltpoll adaptation, run by the owner after a park: a park
    /// no longer than the maximum window means polling would have
    /// caught the wake, so the window grows — from zero to
    /// `grow_start_ticks`, by `IDLE_POLL_GROW` otherwise — while a
    /// longer park halves it toward the zero "no polling" floor.
    pub(crate) fn adapt_poll_limit(
        &self,
        parked_ticks: u64,
        grow_start_ticks: u64,
        max_ticks: u64,
    ) {
        let limit = self.poll_limit_ticks();
        let limit = if parked_ticks <= max_ticks {
            if limit == 0 {
                grow_start_ticks
            } else {
                (limit * IDLE_POLL_GROW).min(max_ticks)
            }
        } else {
            limit / IDLE_POLL_SHRINK
        };
        self.set_poll_limit_ticks(limit);
    }
}

/// How `Executor::park_until_work` left the idle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdleOutcome {
    /// Work arrived while polling; `polled_ticks` were spent polling.
    Polled { polled_ticks: u64 },
    /// The poll window expired and the processor parked;
    /// `polled_ticks` spent polling, `parked_ticks` spent in
    /// `park_current`.
    Parked {
        polled_ticks: u64,
        parked_ticks: u64,
    },
}

/// Hardware completion hook driven by [`Executor::park_until_work_with_poller`](crate::exec::Executor::park_until_work_with_poller).
///
/// Lets a processor poll its own local device completions while running or
/// spinning in [`IdleState::Polling`] with device interrupts suppressed,
/// then re-arm interrupts and re-test under
/// [`LocalInterruptsMasked`](helios_hal::critical_section::LocalInterruptsMasked)
/// right before halting in `park_current`.
///
/// # Concurrency contract
///
/// Every method runs only on the owning processor:
/// - `poll` runs with local interrupts enabled; it must not block.
/// - `prepare_park` runs under `LocalInterruptsMasked` right before
///   `park_current`; it must not spin on locks or allocate, and returns
///   `true` if parking must be aborted (completion observed or lock
///   contended).
/// - `leave_park` runs immediately after `park_current` returns with
///   interrupts unmasked again.
pub trait IdlePoller {
    /// Polls local device completions during `IdleState::Polling`, raising
    /// any waiter without taking an interrupt. Returns `true` if work was
    /// observed and the idle loop should return immediately.
    fn poll(&self) -> bool;

    /// Re-enables local device interrupts under `LocalInterruptsMasked`,
    /// fences, and re-tests for pending completions before `park_current`.
    /// Returns `true` to abort the halt.
    fn prepare_park(&self) -> bool;

    /// Suppresses local device interrupts after waking from `park_current`
    /// for the upcoming active and idle-polling phase.
    fn leave_park(&self);

    /// Runs one bounded unit of background idle work (such as a single
    /// debug-console UART FIFO chunk) only after every runnable local, global,
    /// and stolen task on this processor has stalled.
    ///
    /// Returns `true` when background work made progress and the run loop
    /// should re-check runnable tasks before parking or running another unit.
    fn run_idle_work(&self) -> bool {
        false
    }

    /// Notifies background idle work when runnable tasks preempted an idle
    /// drain pass so another idle processor can finish any remaining work.
    fn on_busy_after_idle_work(&self) {}
}

/// An [`IdlePoller`] that watches no device.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoIdlePoller;

impl IdlePoller for NoIdlePoller {
    fn poll(&self) -> bool {
        false
    }

    fn prepare_park(&self) -> bool {
        false
    }

    fn leave_park(&self) {}
}
