extern crate alloc;
#[cfg(test)]
extern crate std;

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::cell::UnsafeCell;
use core::future::Future;
use core::ops::{Deref, DerefMut};
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

use crate::sync_prim::{
    AtomicBool, AtomicPtr, AtomicU8, AtomicU64, AtomicUsize, Ordering, SpinMutex,
    atomic_ptr_get_mut, atomic_u64_get_mut, atomic_usize_get_mut,
};

use crate::wait_list::{
    DeferredWake, IrqSafeMutex, STATE_DONE, STATE_GRANTED, STATE_IDLE, STATE_PARKED,
    STATE_WOKEN_BROADCAST, STATE_WOKEN_PERMIT, WAKE_BATCH, WaitList, WaitNode,
};

const PROGRESS_HAS_WAITERS: u64 = 1;
const PROGRESS_GEN_SHIFT: u32 = 1;
const PROGRESS_GEN_STEP: u64 = 1 << PROGRESS_GEN_SHIFT;

const NOTIFY_HAS_INLINE_GEN: u64 = 1 << 0;
const NOTIFY_HAS_DETACHED_GEN: u64 = 1 << 1;
const NOTIFY_GEN_WAITERS_MASK: u64 = NOTIFY_HAS_INLINE_GEN | NOTIFY_HAS_DETACHED_GEN;
const NOTIFY_GEN_SHIFT: u32 = 2;
const NOTIFY_GEN_STEP: u64 = 1 << NOTIFY_GEN_SHIFT;

const NOTIFY_HAS_INLINE_PERMIT: usize = 1 << (usize::BITS - 1);
const NOTIFY_HAS_DETACHED_PERMIT: usize = 1 << (usize::BITS - 2);
const NOTIFY_PERMIT_WAITERS_MASK: usize = NOTIFY_HAS_INLINE_PERMIT | NOTIFY_HAS_DETACHED_PERMIT;
const NOTIFY_PERMIT_COUNT_MASK: usize = !NOTIFY_PERMIT_WAITERS_MASK;
/// Saturation ceiling leaving half the count range as headroom so
/// `notify_one`'s single-instruction `fetch_add(1)` can never carry into
/// `NOTIFY_PERMIT_WAITERS_MASK` before rolling back.
const NOTIFY_PERMIT_SATURATE: usize = NOTIFY_PERMIT_COUNT_MASK >> 1;

const MUTEX_LOCKED: u8 = 1 << 0;
const MUTEX_HAS_WAITERS: u8 = 1 << 1;

const RW_WRITER_ACTIVE: usize = 1 << (usize::BITS - 1);
const RW_HAS_WAITERS: usize = 1 << (usize::BITS - 2);
const RW_READER_MASK: usize = !(RW_WRITER_ACTIVE | RW_HAS_WAITERS);
/// Ceiling leaving half the reader-count range as headroom so optimistic
/// `fetch_add(1)` in `RawRwLock::try_read_raw` can never carry into
/// `RW_HAS_WAITERS` before rolling back.
const RW_MAX_READERS: usize = RW_READER_MASK >> 1;

const RW_TAG_READER: u8 = 0;
const RW_TAG_WRITER: u8 = 1;

/// Shared waiter queue for detached [`NotifyWaiter`] registrations.
///
/// Created lazily only if a [`NotifyWaiter`] actually parks on a [`Notify`], so
/// `Notify::new()` stays `const fn` with zero allocation and `Notified<'a>`
/// never allocates. Reference-counted so a [`NotifyWaiter`] that outlives its
/// [`Notify`] can still unlink cleanly on drop without touching freed memory.
struct DetachedQueue {
    notify_dropped: AtomicBool,
    waiters: IrqSafeMutex<WaitList<u64>>,
}

impl DetachedQueue {
    fn new() -> Self {
        Self {
            notify_dropped: AtomicBool::new(false),
            waiters: IrqSafeMutex::new(WaitList::new()),
        }
    }

    fn mark_notify_dropped(&self) {
        self.notify_dropped.store(true, Ordering::Release);
    }

    fn wake_permits(&self, mut count: usize, notify: &Notify) -> usize {
        if count == 0 {
            return 0;
        }
        let mut woken_total = 0;
        let mut batch: [Option<Waker>; WAKE_BATCH] = [const { None }; WAKE_BATCH];
        while count > 0 {
            let take = count.min(WAKE_BATCH);
            let taken = self.waiters.with(|list| {
                let mut popped = 0;
                while popped < take {
                    // SAFETY: every linked node in `list` is owned by a live
                    // pinned `DetachedSlot` whose `Drop` unlinks it before free.
                    let Some(waker) = (unsafe { list.pop_front(STATE_WOKEN_PERMIT) }) else {
                        break;
                    };
                    batch[popped] = Some(waker);
                    popped += 1;
                }
                if list.is_empty() {
                    notify.clear_detached_waiter_flags();
                }
                popped
            });
            for slot in batch[..taken].iter_mut() {
                if let Some(waker) = slot.take() {
                    waker.wake();
                }
            }
            woken_total += taken;
            count -= taken;
            if taken < take {
                break;
            }
        }
        woken_total
    }

    fn wake_broadcast(&self, new_gen: u64, notify: &Notify) {
        let mut batch: [Option<Waker>; WAKE_BATCH] = [const { None }; WAKE_BATCH];
        loop {
            let taken = self.waiters.with(|list| {
                let mut popped = 0;
                while popped < WAKE_BATCH {
                    // SAFETY: every linked node in `list` is owned by a live
                    // pinned `DetachedSlot`.
                    let Some(observed) = (unsafe { list.peek_front_tag() }) else {
                        break;
                    };
                    if observed >= new_gen {
                        break;
                    }
                    // SAFETY: `peek_front_tag` confirmed a live head node.
                    let waker = unsafe { list.pop_front(STATE_WOKEN_BROADCAST) };
                    batch[popped] = waker;
                    popped += 1;
                }
                if list.is_empty() {
                    notify.clear_detached_waiter_flags();
                }
                popped
            });
            for slot in batch[..taken].iter_mut() {
                if let Some(waker) = slot.take() {
                    waker.wake();
                }
            }
            if taken < WAKE_BATCH {
                break;
            }
        }
    }
}

struct DetachedSlot {
    queue: Arc<DetachedQueue>,
    node: WaitNode<u64>,
}

impl Drop for DetachedSlot {
    fn drop(&mut self) {
        let state = self.node.state.load(Ordering::Acquire);
        if state == STATE_IDLE || state == STATE_WOKEN_BROADCAST {
            return;
        }
        let mut drop_waker = None;
        let mut forward_waker = None;
        self.queue.waiters.with(|list| {
            let current = self.node.state.load(Ordering::Relaxed);
            if current == STATE_PARKED {
                let node_ptr = self.node.ptr();
                // SAFETY: `self.node` is pinned inside `Pin<Box<DetachedSlot>>`
                // and is currently linked in `list`.
                drop_waker = unsafe { list.unlink(node_ptr) };
            } else if current == STATE_WOKEN_PERMIT
                && !self.queue.notify_dropped.load(Ordering::Acquire)
            {
                // This waiter was woken for a permit and dropped before polling;
                // forward the wake to another parked detached waiter if present.
                // SAFETY: every linked node in `list` is alive until unlinked.
                forward_waker = unsafe { list.pop_front(STATE_WOKEN_PERMIT) };
            }
        });
        drop(drop_waker);
        if let Some(waker) = forward_waker {
            waker.wake();
        }
    }
}

/// Interrupt-safe notification primitive for bridging kernel events into async tasks.
///
/// # Contract
///
/// A notification is either a *permit* handed to exactly one waiter or a
/// *broadcast* delivered to the waits that already exist. The two never
/// mix:
///
/// - [`Notify::notify_one`] and [`Notify::notify_count`] store permits.
///   A permit outlives the call, so an interrupt that lands before any
///   task awaits is still observed by the next [`Notify::notified`], and
///   each stored permit is consumed exactly once. Each banked permit wakes
///   one additional parked waiter.
/// - [`Notify::notify_one_coalesced`] stores at most one permit. It is
///   the level-triggered form for a single consumer that re-reads shared
///   state after every wake, where a burst of events is one wake.
/// - [`Notify::notify_all`] is a broadcast and stores nothing. It
///   releases every wait that exists when it is called; a wait created
///   afterwards parks, exactly like tokio's `Notify::notify_waiters`.
///
/// Banking permits for waits that have not happened yet is what
/// [`Notify::notify_all`] must never do: the permits are never drained,
/// so every later `notified().await` completes without an event, and a
/// consumer shaped as `loop { work(); signal.notified().await; }` stops
/// returning `Pending` — on a cooperative executor that is a processor
/// removed from the scheduler, not a busy task.
///
/// # Arm before you test
///
/// Because a broadcast is not banked, a caller waiting on state that a
/// broadcast publishes must create its wait *before* it inspects that
/// state:
///
/// ```ignore
/// loop {
///     let wait = signal.notified(); // arm
///     if published() {              // test
///         break;
///     }
///     wait.await;                   // park
/// }
/// ```
///
/// [`Notify::notified`] and [`Notify::waiter`] sample the broadcast
/// generation when they are *created*, not when they are first polled,
/// so a broadcast raised between the test and the park still completes
/// the wait. A retry loop or a timed re-probe is not a substitute.
///
/// # SMP contract
///
/// - Every notify entry point is allocation-free and safe to call from
///   interrupt context on any processor, and never takes the machine-wide
///   critical section. Waiter-presence bits are packed into `permits` and
///   `generation`, so when no waiter is parked a notify completes in a single
///   atomic RMW with no `SeqCst` fence or secondary queue-pointer loads. When
///   waiters are parked, it takes only this `Notify`'s per-object IRQ-safe
///   spin lock (masking local interrupts only), pops wakers into a stack
///   batch, releases the lock, and wakes them outside the lock.
/// - [`Notify::notified`] embeds an intrusive waiter node directly inside
///   [`Notified`], so creating, polling, waking, and dropping [`Notified`]
///   never allocate and take only the per-object IRQ-safe spin lock.
/// - [`Notify::waiter`] arms without allocating; a reusable [`NotifyWaiter`]
///   allocates its pinned slot only on its first park and reuses it across
///   subsequent polls, wakes, and drops without allocating again.
/// - Waiting never spins.
pub struct Notify {
    /// Low bits hold the saturating permit count (`NOTIFY_PERMIT_COUNT_MASK`);
    /// top two bits carry `NOTIFY_HAS_INLINE_PERMIT` and
    /// `NOTIFY_HAS_DETACHED_PERMIT`, mutated under the corresponding waiter
    /// queue lock.
    permits: AtomicUsize,
    /// Bits `63..2` hold the monotonic broadcast generation bumped once per
    /// [`Notify::notify_all`]; bits `0..=1` carry `NOTIFY_HAS_INLINE_GEN` and
    /// `NOTIFY_HAS_DETACHED_GEN`.
    generation: AtomicU64,
    waiters: IrqSafeMutex<WaitList<u64>>,
    /// Optional refcounted queue for detached [`NotifyWaiter`]s; null until a
    /// [`NotifyWaiter`] first parks on this `Notify`.
    detached: AtomicPtr<DetachedQueue>,
}

/// Future returned by [`Notify::notified`].
#[must_use = "futures do nothing unless awaited"]
pub struct Notified<'a> {
    notify: &'a Notify,
    observed: u64,
    node: WaitNode<u64>,
}

/// Reusable state for polling a [`Notify`] across `poll_fn` loops or inside
/// structs that cannot borrow `&'a Notify`.
///
/// Created by [`Notify::waiter`], which arms it against the current
/// broadcast generation. It re-arms itself every time a wait completes,
/// so a caller that keeps one across a `poll_fn` loop stays covered by
/// the arm-before-test discipline without rebuilding it.
pub struct NotifyWaiter {
    observed: u64,
    slot: Option<Pin<Box<DetachedSlot>>>,
}

/// Broadcast progress signal for level-triggered "something moved" events.
///
/// [`Notify`] hands out permits, so one signal is claimed by exactly one
/// waiter and a broadcast has to know in advance how many waiters exist.
/// A progress signal instead publishes a monotonically increasing
/// generation: a waiter samples it with [`ProgressSignal::mark`] before
/// it inspects the state it is waiting on, then parks on
/// [`ProgressSignal::changed`]. Every waiter observes every signal,
/// including one raised between the inspection and the park, and a
/// signal with no waiters costs a single atomic increment with no `SeqCst`
/// fence or secondary load.
///
/// # SMP contract
///
/// - [`ProgressSignal::signal`] is allocation-free, safe to call from
///   interrupt context on any processor, and never takes the machine-wide
///   critical section. Bit 0 of `state` packs `HAS_WAITERS` alongside the
///   63-bit generation, so when no waiter is parked `signal` is a single
///   lock-free `fetch_add`; otherwise it takes only this signal's per-object
///   IRQ-safe spin lock, pops waiters in stack batches, releases the lock,
///   and wakes them outside the lock.
/// - [`ProgressSignal::mark`] is a plain acquire load.
/// - [`ProgressSignal::changed`] embeds its intrusive waiter node in
///   [`ProgressChanged`], so listening and dropping never allocate and
///   never spin.
pub struct ProgressSignal {
    /// Bit 0 (`PROGRESS_HAS_WAITERS`) is set whenever at least one waiter is
    /// linked in `waiters`. Bits `63..1` store the monotonic generation.
    state: AtomicU64,
    waiters: IrqSafeMutex<WaitList<u64>>,
}

/// A [`ProgressSignal`] generation sampled by a waiter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgressMark(u64);

impl ProgressMark {
    /// The generation this mark sampled.
    pub const fn generation(self) -> u64 {
        self.0
    }

    /// The mark of generation `generation`, for a holder that carried the
    /// number across a boundary that cannot name this type.
    pub const fn from_generation(generation: u64) -> Self {
        Self(generation)
    }
}

/// Future returned by [`ProgressSignal::changed`].
#[must_use = "futures do nothing unless awaited"]
pub struct ProgressChanged<'a> {
    signal: &'a ProgressSignal,
    mark: ProgressMark,
    node: WaitNode<u64>,
}

/// Raw async mutex state without protected payload storage.
///
/// This is the scheduling primitive used by both kernel-internal mutexes and
/// hosted component resources. Acquisition never spins. Interrupt handlers must
/// not await or release this lock directly; instead they should record work
/// and wake a task through [`Notify`].
///
/// # SMP contract
///
/// - Uncontended `try_lock`, `lock`, and lease drop are lock-free single-CAS
///   operations with zero heap allocation.
/// - Contended waits embed an intrusive node inside the lock future and
///   enqueue on a per-object FIFO wait list guarded by a per-object spin lock,
///   with direct ownership handoff on unlock and zero heap allocation.
/// - Dropping a lock future that was already granted ownership passes the lock
///   to the next waiter, keeping cancellation deadlock-free.
pub struct RawMutex {
    state: AtomicU8,
    waiters: SpinMutex<WaitList<()>>,
}

/// Borrowed raw mutex lease.
pub struct RawMutexLease<'a> {
    mutex: &'a RawMutex,
}

/// Owned raw mutex lease for resource-style integrations.
pub struct OwnedRawMutexLease {
    mutex: Arc<RawMutex>,
}

/// Async mutex backed by kernel wakeups instead of spinning.
pub struct Mutex<T> {
    raw: RawMutex,
    value: UnsafeCell<T>,
}

/// Guard returned by [`Mutex::lock`].
pub struct MutexGuard<'a, T> {
    _lease: RawMutexLease<'a>,
    value: *mut T,
}

/// Raw async reader/writer lock state without protected payload storage.
///
/// Uses a fair writer-preference FIFO wait queue that blocks new readers once
/// a writer has started waiting, avoiding starvation on mutation-heavy control
/// paths. Interrupt handlers must not await or release this lock directly.
///
/// # SMP contract
///
/// - Uncontended `try_read`, `read`, `try_write`, `write`, and lease drop are
///   lock-free atomic operations with zero heap allocation.
/// - Contended waits embed an intrusive node inside the read/write future and
///   enqueue on a per-object FIFO wait list guarded by a per-object spin lock,
///   with direct ownership handoff, zero heap allocation, and cancel-safe
///   cleanup (cancelling a waiting writer wakes any leading readers queued
///   behind it).
pub struct RawRwLock {
    state: AtomicUsize,
    waiters: SpinMutex<WaitList<u8>>,
}

/// Borrowed shared raw rwlock lease.
pub struct RawRwLockReadLease<'a> {
    lock: &'a RawRwLock,
}

/// Owned shared raw rwlock lease.
pub struct OwnedRawRwLockReadLease {
    lock: Arc<RawRwLock>,
}

/// Borrowed exclusive raw rwlock lease.
pub struct RawRwLockWriteLease<'a> {
    lock: &'a RawRwLock,
}

/// Owned exclusive raw rwlock lease.
pub struct OwnedRawRwLockWriteLease {
    lock: Arc<RawRwLock>,
}

/// Async reader/writer lock with writer preference.
pub struct RwLock<T> {
    raw: RawRwLock,
    value: UnsafeCell<T>,
}

/// Shared guard returned by [`RwLock::read`].
pub struct RwLockReadGuard<'a, T> {
    _lease: RawRwLockReadLease<'a>,
    value: *const T,
}

/// Exclusive guard returned by [`RwLock::write`].
pub struct RwLockWriteGuard<'a, T> {
    _lease: RawRwLockWriteLease<'a>,
    value: *mut T,
}

impl Notify {
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            permits: AtomicUsize::new(0),
            generation: AtomicU64::new(0),
            waiters: IrqSafeMutex::new(WaitList::new()),
            detached: AtomicPtr::new(core::ptr::null_mut()),
        }
    }

    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            permits: AtomicUsize::new(0),
            generation: AtomicU64::new(0),
            waiters: IrqSafeMutex::new(WaitList::new()),
            detached: AtomicPtr::new(core::ptr::null_mut()),
        }
    }

    #[inline]
    fn clear_inline_waiter_flags(&self) {
        self.generation
            .fetch_and(!NOTIFY_HAS_INLINE_GEN, Ordering::Release);
        self.permits
            .fetch_and(!NOTIFY_HAS_INLINE_PERMIT, Ordering::Release);
    }

    #[inline]
    fn clear_detached_waiter_flags(&self) {
        self.generation
            .fetch_and(!NOTIFY_HAS_DETACHED_GEN, Ordering::Release);
        self.permits
            .fetch_and(!NOTIFY_HAS_DETACHED_PERMIT, Ordering::Release);
    }

    /// Returns a future that resolves on the next notification.
    ///
    /// The wait is armed here: it consumes a permit stored by
    /// [`Self::notify_one`] or completes on a [`Self::notify_all`] raised
    /// from this point on. Creating the future before testing the state
    /// it waits for is what makes a broadcast impossible to lose.
    pub fn notified(&self) -> Notified<'_> {
        Notified {
            notify: self,
            observed: self.generation.load(Ordering::Acquire) >> NOTIFY_GEN_SHIFT,
            node: WaitNode::new(0),
        }
    }

    /// Arms a reusable wait, as [`Self::notified`] does for a future.
    pub fn waiter(&self) -> NotifyWaiter {
        NotifyWaiter {
            observed: self.generation.load(Ordering::Acquire) >> NOTIFY_GEN_SHIFT,
            slot: None,
        }
    }

    pub fn poll_notified(&self, cx: &mut Context<'_>, waiter: &mut NotifyWaiter) -> Poll<()> {
        let generation = self.generation.load(Ordering::Acquire) >> NOTIFY_GEN_SHIFT;
        if generation != waiter.observed {
            // A broadcast landed after this wait was armed. It is not
            // a permit, so nothing is claimed here.
            let was_woken_by_permit = waiter.unlink_and_rearm(generation, self);
            if was_woken_by_permit {
                self.forward_permit_wake_if_needed();
            }
            return Poll::Ready(());
        }

        if self.try_claim_permit() {
            waiter.unlink_and_rearm(generation, self);
            return Poll::Ready(());
        }

        let queue = self.detached_queue();
        let slot = waiter.slot.get_or_insert_with(|| {
            Box::pin(DetachedSlot {
                queue: queue.clone(),
                node: WaitNode::new(0),
            })
        });
        assert!(
            Arc::ptr_eq(&slot.queue, &queue),
            "NotifyWaiter polled against a different Notify than it parked on"
        );

        let mut old_waker = None;
        let mut unlinked_waker = None;
        let mut ready_by_broadcast = false;
        let mut ready_by_permit = false;
        let mut was_woken_by_permit = false;
        let mut latest_gen = generation;

        queue.waiters.with(|list| {
            let node_ptr = slot.node.ptr();
            let state = slot.node.state.load(Ordering::Relaxed);
            if state == STATE_WOKEN_PERMIT {
                was_woken_by_permit = true;
            }

            let current_gen = if state == STATE_PARKED {
                // SAFETY: `slot.node` is pinned in `Pin<Box<DetachedSlot>>` and
                // currently linked in `list`.
                old_waker = unsafe { list.update_waker(node_ptr, cx.waker()) };
                self.generation.load(Ordering::Acquire) >> NOTIFY_GEN_SHIFT
            } else {
                // SAFETY: `slot.node` is pinned in `Pin<Box<DetachedSlot>>` and
                // not currently linked in `list`.
                old_waker =
                    unsafe { list.push_back(node_ptr, cx.waker().clone(), waiter.observed) };
                // Single-word modification-order handshake on `generation`.
                self.generation
                    .fetch_or(NOTIFY_HAS_DETACHED_GEN, Ordering::AcqRel)
                    >> NOTIFY_GEN_SHIFT
            };

            if current_gen != waiter.observed {
                latest_gen = current_gen;
                ready_by_broadcast = true;
                // SAFETY: `slot.node` is currently linked in `list`.
                unlinked_waker = unsafe { list.unlink(node_ptr) };
                if list.is_empty() {
                    self.clear_detached_waiter_flags();
                }
            } else {
                let claimed = if state == STATE_PARKED {
                    self.try_claim_permit()
                } else {
                    // Single-word modification-order handshake on `permits`.
                    self.try_claim_permit_or_mark_waiter(NOTIFY_HAS_DETACHED_PERMIT)
                };
                if claimed {
                    latest_gen = current_gen;
                    ready_by_permit = true;
                    // SAFETY: `slot.node` is currently linked in `list`.
                    unlinked_waker = unsafe { list.unlink(node_ptr) };
                    if list.is_empty() {
                        self.clear_detached_waiter_flags();
                    }
                }
            }
        });

        drop(old_waker);
        drop(unlinked_waker);

        if ready_by_broadcast {
            waiter.observed = latest_gen;
            if was_woken_by_permit {
                self.forward_permit_wake_if_needed();
            }
            return Poll::Ready(());
        }
        if ready_by_permit {
            waiter.observed = latest_gen;
            return Poll::Ready(());
        }
        Poll::Pending
    }

    /// Current broadcast generation counter, incremented by each
    /// [`Notify::notify_all`].
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire) >> NOTIFY_GEN_SHIFT
    }

    /// Stores one permit, claimed by exactly one wait.
    ///
    /// The permit outlives the call: a wait that arrives later claims it
    /// and completes, and no second wait can claim the same permit.
    ///
    /// This operation is non-blocking, allocation-free, and suitable for
    /// interrupt context.
    pub fn notify_one(&self) {
        let prev = self.permits.fetch_add(1, Ordering::AcqRel);
        if (prev & NOTIFY_PERMIT_COUNT_MASK) >= NOTIFY_PERMIT_SATURATE {
            self.permits.fetch_sub(1, Ordering::Relaxed);
        }
        let waiter_flags = prev & NOTIFY_PERMIT_WAITERS_MASK;
        if waiter_flags != 0 {
            self.wake_permits_masked(1, waiter_flags);
        }
    }

    /// Signals one waiter only when no notification is already pending.
    ///
    /// Use this for level-triggered progress signals where one wake is enough
    /// to make the waiter observe the latest state.
    pub fn notify_one_coalesced(&self) {
        let mut current = self.permits.load(Ordering::Relaxed);
        loop {
            let count = current & NOTIFY_PERMIT_COUNT_MASK;
            let next = if count == 0 { current | 1 } else { current };
            // Perform a succeeding AcqRel RMW even when `count > 0` so the
            // consumer that later claims that permit synchronizes-with writes
            // published before this coalesced signal on weak memory models.
            match self.permits.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(prev) => {
                    if count == 0 {
                        let waiter_flags = prev & NOTIFY_PERMIT_WAITERS_MASK;
                        if waiter_flags != 0 {
                            self.wake_permits_masked(1, waiter_flags);
                        }
                    }
                    return;
                }
                Err(observed) => current = observed,
            }
        }
    }

    /// Stores `count` permits with one permit update and wakes up to `count`
    /// additional parked waiters.
    ///
    /// Each permit is claimed by exactly one wait, so this is the form a
    /// caller uses when it knows how many waiters it owes a wake — a
    /// futex waking `n` of its waiters, say. Pass a count, never a bound
    /// standing in for "everyone": that is [`Self::notify_all`].
    ///
    /// This operation is non-blocking, allocation-free, and suitable for
    /// interrupt context.
    pub fn notify_count(&self, count: usize) {
        if count == 0 {
            return;
        }
        if count == 1 {
            self.notify_one();
            return;
        }
        let prev = self.add_permits(count);
        let waiter_flags = prev & NOTIFY_PERMIT_WAITERS_MASK;
        if waiter_flags != 0 {
            self.wake_permits_masked(count, waiter_flags);
        }
    }

    /// Releases every wait that exists right now, storing no permit.
    ///
    /// A wait armed before this call completes; a wait armed after it
    /// parks until the next notification. Callers whose waiters test
    /// shared state must arm before they test — see the type's
    /// arm-before-test note — because there is no banked permit to
    /// cover the gap.
    ///
    /// This operation is non-blocking, allocation-free, and suitable for
    /// interrupt context.
    pub fn notify_all(&self) {
        let prev = self.generation.fetch_add(NOTIFY_GEN_STEP, Ordering::AcqRel);
        let waiter_flags = prev & NOTIFY_GEN_WAITERS_MASK;
        if waiter_flags == 0 {
            return;
        }
        let new_gen = (prev >> NOTIFY_GEN_SHIFT).wrapping_add(1);
        self.wake_broadcast_masked(new_gen, waiter_flags);
    }

    fn add_permits(&self, permits: usize) -> usize {
        let mut current = self.permits.load(Ordering::Relaxed);

        loop {
            let flags = current & NOTIFY_PERMIT_WAITERS_MASK;
            let count = current & NOTIFY_PERMIT_COUNT_MASK;
            let next_count = count.saturating_add(permits).min(NOTIFY_PERMIT_SATURATE);
            let next = flags | next_count;
            match self.permits.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(prev) => return prev,
                Err(observed) => current = observed,
            }
        }
    }

    fn try_claim_permit(&self) -> bool {
        let mut current = self.permits.load(Ordering::Acquire);

        loop {
            let count = current & NOTIFY_PERMIT_COUNT_MASK;
            if count == 0 {
                return false;
            }
            let next = (current & NOTIFY_PERMIT_WAITERS_MASK) | (count - 1);
            match self.permits.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(observed) => current = observed,
            }
        }
    }

    /// Atomically either claims one banked permit (returning `true`) or sets
    /// `waiter_flag` on `self.permits` while observing zero permits (returning
    /// `false`). Both branches execute a succeeding `AcqRel` RMW on
    /// `self.permits`, ordering against concurrent permit producers without a
    /// `SeqCst` fence.
    fn try_claim_permit_or_mark_waiter(&self, waiter_flag: usize) -> bool {
        let mut current = self.permits.load(Ordering::Acquire);

        loop {
            let count = current & NOTIFY_PERMIT_COUNT_MASK;
            if count > 0 {
                let next = (current & NOTIFY_PERMIT_WAITERS_MASK) | (count - 1);
                match self.permits.compare_exchange_weak(
                    current,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return true,
                    Err(observed) => current = observed,
                }
            } else {
                let next = current | waiter_flag;
                match self.permits.compare_exchange_weak(
                    current,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return false,
                    Err(observed) => current = observed,
                }
            }
        }
    }

    fn forward_permit_wake_if_needed(&self) {
        let current = self.permits.load(Ordering::Acquire);
        let waiter_flags = current & NOTIFY_PERMIT_WAITERS_MASK;
        if (current & NOTIFY_PERMIT_COUNT_MASK) > 0 && waiter_flags != 0 {
            self.wake_permits_masked(1, waiter_flags);
        }
    }

    fn wake_permits_masked(&self, mut count: usize, waiter_flags: usize) {
        if count == 0 {
            return;
        }

        if waiter_flags & NOTIFY_HAS_INLINE_PERMIT != 0 {
            let mut batch: [Option<Waker>; WAKE_BATCH] = [const { None }; WAKE_BATCH];
            while count > 0 {
                let take = count.min(WAKE_BATCH);
                let taken = self.waiters.with(|list| {
                    let mut popped = 0;
                    while popped < take {
                        // SAFETY: every linked node belongs to a live pinned
                        // `Notified<'a>` borrowing `self`.
                        let Some(waker) = (unsafe { list.pop_front(STATE_WOKEN_PERMIT) }) else {
                            break;
                        };
                        batch[popped] = Some(waker);
                        popped += 1;
                    }
                    if list.is_empty() {
                        self.clear_inline_waiter_flags();
                    }
                    popped
                });
                for slot in batch[..taken].iter_mut() {
                    if let Some(waker) = slot.take() {
                        waker.wake();
                    }
                }
                count -= taken;
                if taken < take {
                    break;
                }
            }
        }

        if count > 0 && waiter_flags & NOTIFY_HAS_DETACHED_PERMIT != 0 {
            let ptr = self.detached.load(Ordering::Acquire);
            if !ptr.is_null() {
                // SAFETY: `self` holds one strong reference to `DetachedQueue`
                // until `Notify::drop`, which cannot run while `&self` is live.
                let queue = unsafe { &*ptr };
                let _ = queue.wake_permits(count, self);
            }
        }
    }

    fn wake_broadcast_masked(&self, new_gen: u64, waiter_flags: u64) {
        if waiter_flags & NOTIFY_HAS_INLINE_GEN != 0 {
            let mut batch: [Option<Waker>; WAKE_BATCH] = [const { None }; WAKE_BATCH];
            loop {
                let taken = self.waiters.with(|list| {
                    let mut popped = 0;
                    while popped < WAKE_BATCH {
                        // SAFETY: every linked node belongs to a live pinned
                        // `Notified<'a>`.
                        let Some(observed) = (unsafe { list.peek_front_tag() }) else {
                            break;
                        };
                        if observed >= new_gen {
                            break;
                        }
                        // SAFETY: `peek_front_tag` confirmed a live head node.
                        let waker = unsafe { list.pop_front(STATE_WOKEN_BROADCAST) };
                        batch[popped] = waker;
                        popped += 1;
                    }
                    if list.is_empty() {
                        self.clear_inline_waiter_flags();
                    }
                    popped
                });
                for slot in batch[..taken].iter_mut() {
                    if let Some(waker) = slot.take() {
                        waker.wake();
                    }
                }
                if taken < WAKE_BATCH {
                    break;
                }
            }
        }

        if waiter_flags & NOTIFY_HAS_DETACHED_GEN != 0 {
            let ptr = self.detached.load(Ordering::Acquire);
            if !ptr.is_null() {
                // SAFETY: `self` holds one strong reference to `DetachedQueue`
                // until `Notify::drop`, which cannot run while `&self` is live.
                let queue = unsafe { &*ptr };
                queue.wake_broadcast(new_gen, self);
            }
        }
    }

    #[cfg(test)]
    fn permit_count(&self) -> usize {
        self.permits.load(Ordering::Acquire) & NOTIFY_PERMIT_COUNT_MASK
    }

    fn detached_queue(&self) -> Arc<DetachedQueue> {
        let ptr = self.detached.load(Ordering::Acquire);
        if !ptr.is_null() {
            return clone_detached_queue(ptr);
        }
        let fresh = Arc::new(DetachedQueue::new());
        let fresh_ptr = Arc::into_raw(fresh.clone()).cast_mut();
        match self.detached.compare_exchange(
            core::ptr::null_mut(),
            fresh_ptr,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => fresh,
            Err(existing) => {
                // SAFETY: `fresh_ptr` came from `Arc::into_raw` above and lost
                // the race to install into `self.detached`.
                drop(unsafe { Arc::from_raw(fresh_ptr) });
                clone_detached_queue(existing)
            }
        }
    }
}

fn clone_detached_queue(ptr: *const DetachedQueue) -> Arc<DetachedQueue> {
    // SAFETY: `ptr` was installed by `Arc::into_raw` and its owning `Notify`
    // keeps at least one strong reference alive for the duration of `&self`.
    unsafe { Arc::increment_strong_count(ptr) };
    // SAFETY: the strong count was just incremented for this handle.
    unsafe { Arc::from_raw(ptr) }
}

impl Default for Notify {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Notify {
    fn drop(&mut self) {
        debug_assert_eq!(
            atomic_u64_get_mut(&mut self.generation) & NOTIFY_HAS_INLINE_GEN,
            0,
            "Notify dropped with inline Notified futures still linked"
        );
        debug_assert_eq!(
            atomic_usize_get_mut(&mut self.permits) & NOTIFY_HAS_INLINE_PERMIT,
            0,
            "Notify dropped with inline Notified futures still linked"
        );
        let ptr = atomic_ptr_get_mut(&mut self.detached);
        if !ptr.is_null() {
            // SAFETY: `ptr` came from `Arc::into_raw` when installed into
            // `self.detached`, and `Notify` owns that strong reference.
            let queue = unsafe { Arc::from_raw(ptr) };
            queue.mark_notify_dropped();
        }
    }
}

impl NotifyWaiter {
    /// Unlinks any active registration and re-arms at `generation`.
    ///
    /// Returns `true` if this waiter had been popped by a permit notification
    /// (and therefore did not yet consume that permit if completing via a
    /// broadcast).
    fn unlink_and_rearm(&mut self, generation: u64, notify: &Notify) -> bool {
        self.observed = generation;
        let Some(slot) = self.slot.as_ref() else {
            return false;
        };
        let state = slot.node.state.load(Ordering::Acquire);
        if state == STATE_IDLE {
            return false;
        }
        if state == STATE_WOKEN_BROADCAST {
            slot.node.state.store(STATE_IDLE, Ordering::Release);
            return false;
        }
        if state == STATE_WOKEN_PERMIT {
            slot.node.state.store(STATE_IDLE, Ordering::Release);
            return true;
        }
        let mut drop_waker = None;
        let mut was_woken_by_permit = false;
        slot.queue.waiters.with(|list| {
            let current = slot.node.state.load(Ordering::Relaxed);
            if current == STATE_PARKED {
                let node_ptr = slot.node.ptr();
                // SAFETY: `slot.node` is pinned in `Pin<Box<DetachedSlot>>` and
                // linked in `list`.
                drop_waker = unsafe { list.unlink(node_ptr) };
                if list.is_empty() {
                    notify.clear_detached_waiter_flags();
                }
            } else {
                was_woken_by_permit = current == STATE_WOKEN_PERMIT;
                slot.node.state.store(STATE_IDLE, Ordering::Release);
            }
        });
        drop(drop_waker);
        was_woken_by_permit
    }
}

impl Notified<'_> {
    /// Unlinks `self.node` if currently parked and resets its state to `IDLE`.
    /// Returns `true` if the node had been woken by a permit notification.
    fn unlink_if_needed(&self) -> bool {
        let state = self.node.state.load(Ordering::Acquire);
        if state == STATE_IDLE {
            return false;
        }
        if state == STATE_WOKEN_BROADCAST {
            self.node.state.store(STATE_IDLE, Ordering::Release);
            return false;
        }
        if state == STATE_WOKEN_PERMIT {
            self.node.state.store(STATE_IDLE, Ordering::Release);
            return true;
        }
        let mut drop_waker = None;
        let mut was_woken_by_permit = false;
        self.notify.waiters.with(|list| {
            let current = self.node.state.load(Ordering::Relaxed);
            if current == STATE_PARKED {
                let node_ptr = self.node.ptr();
                // SAFETY: `self.node` is pinned while linked in `list`.
                drop_waker = unsafe { list.unlink(node_ptr) };
                if list.is_empty() {
                    self.notify.clear_inline_waiter_flags();
                }
            } else {
                was_woken_by_permit = current == STATE_WOKEN_PERMIT;
                self.node.state.store(STATE_IDLE, Ordering::Release);
            }
        });
        drop(drop_waker);
        was_woken_by_permit
    }
}

impl Future for Notified<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // Read every field through a shared reference so no `&mut Self` aliases
        // pointers stored in `self.notify.waiters`.
        let this = self.into_ref().get_ref();

        let generation = this.notify.generation.load(Ordering::Acquire) >> NOTIFY_GEN_SHIFT;
        if generation != this.observed {
            let was_woken_by_permit = this.unlink_if_needed();
            if was_woken_by_permit {
                this.notify.forward_permit_wake_if_needed();
            }
            return Poll::Ready(());
        }

        if this.notify.try_claim_permit() {
            let _ = this.unlink_if_needed();
            return Poll::Ready(());
        }

        let mut old_waker = None;
        let mut unlinked_waker = None;
        let mut ready_by_broadcast = false;
        let mut ready_by_permit = false;
        let mut was_woken_by_permit = false;

        this.notify.waiters.with(|list| {
            let node_ptr = this.node.ptr();
            let state = this.node.state.load(Ordering::Relaxed);
            if state == STATE_WOKEN_PERMIT {
                was_woken_by_permit = true;
            }

            let current_gen = if state == STATE_PARKED {
                // SAFETY: `this.node` is pinned for the lifetime of this future
                // and is currently linked in `list`.
                old_waker = unsafe { list.update_waker(node_ptr, cx.waker()) };
                this.notify.generation.load(Ordering::Acquire) >> NOTIFY_GEN_SHIFT
            } else {
                // SAFETY: `this.node` is pinned (`Notified` is `!Unpin` and
                // `self` is `Pin`) and `Notified::drop` unlinks before memory
                // reuse.
                old_waker = unsafe { list.push_back(node_ptr, cx.waker().clone(), this.observed) };
                // Single-word modification-order handshake on `generation`.
                this.notify
                    .generation
                    .fetch_or(NOTIFY_HAS_INLINE_GEN, Ordering::AcqRel)
                    >> NOTIFY_GEN_SHIFT
            };

            if current_gen != this.observed {
                ready_by_broadcast = true;
                // SAFETY: `this.node` is currently linked in `list`.
                unlinked_waker = unsafe { list.unlink(node_ptr) };
                if list.is_empty() {
                    this.notify.clear_inline_waiter_flags();
                }
            } else {
                let claimed = if state == STATE_PARKED {
                    this.notify.try_claim_permit()
                } else {
                    // Single-word modification-order handshake on `permits`.
                    this.notify
                        .try_claim_permit_or_mark_waiter(NOTIFY_HAS_INLINE_PERMIT)
                };
                if claimed {
                    ready_by_permit = true;
                    // SAFETY: `this.node` is currently linked in `list`.
                    unlinked_waker = unsafe { list.unlink(node_ptr) };
                    if list.is_empty() {
                        this.notify.clear_inline_waiter_flags();
                    }
                }
            }
        });

        drop(old_waker);
        drop(unlinked_waker);

        if ready_by_broadcast {
            if was_woken_by_permit {
                this.notify.forward_permit_wake_if_needed();
            }
            return Poll::Ready(());
        }
        if ready_by_permit {
            return Poll::Ready(());
        }
        Poll::Pending
    }
}

impl Drop for Notified<'_> {
    fn drop(&mut self) {
        let was_woken_by_permit = self.unlink_if_needed();
        if was_woken_by_permit {
            self.notify.forward_permit_wake_if_needed();
        }
    }
}

impl ProgressSignal {
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
            waiters: IrqSafeMutex::new(WaitList::new()),
        }
    }

    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
            waiters: IrqSafeMutex::new(WaitList::new()),
        }
    }

    /// Samples the current generation.
    ///
    /// The caller must take its mark *before* it inspects the state the
    /// signal describes. A signal raised between the inspection and the
    /// park then still lands after the mark, and [`Self::changed`]
    /// completes immediately instead of parking on a wake that already
    /// happened.
    pub fn mark(&self) -> ProgressMark {
        ProgressMark(self.state.load(Ordering::Acquire) >> PROGRESS_GEN_SHIFT)
    }

    /// Waits until the signal is raised at least once after `mark`.
    pub fn changed(&self, mark: ProgressMark) -> ProgressChanged<'_> {
        ProgressChanged {
            signal: self,
            mark,
            node: WaitNode::new(0),
        }
    }

    /// Publishes progress to every waiter.
    ///
    /// Non-blocking, allocation-free, and safe from interrupt context on any
    /// processor.
    pub fn signal(&self) {
        let prev = self.state.fetch_add(PROGRESS_GEN_STEP, Ordering::AcqRel);
        if prev & PROGRESS_HAS_WAITERS == 0 {
            return;
        }
        let new_gen = (prev >> PROGRESS_GEN_SHIFT).wrapping_add(1);
        let mut batch: [Option<Waker>; WAKE_BATCH] = [const { None }; WAKE_BATCH];
        loop {
            let taken = self.waiters.with(|list| {
                let mut popped = 0;
                while popped < WAKE_BATCH {
                    // SAFETY: every linked node belongs to a live pinned
                    // `ProgressChanged<'a>`.
                    let Some(observed) = (unsafe { list.peek_front_tag() }) else {
                        break;
                    };
                    if observed >= new_gen {
                        break;
                    }
                    // SAFETY: `peek_front_tag` confirmed a live head node.
                    let waker = unsafe { list.pop_front(STATE_WOKEN_BROADCAST) };
                    batch[popped] = waker;
                    popped += 1;
                }
                if list.is_empty() {
                    self.state
                        .fetch_and(!PROGRESS_HAS_WAITERS, Ordering::Release);
                }
                popped
            });
            for slot in batch[..taken].iter_mut() {
                if let Some(waker) = slot.take() {
                    waker.wake();
                }
            }
            if taken < WAKE_BATCH {
                break;
            }
        }
    }
}

impl Default for ProgressSignal {
    fn default() -> Self {
        Self::new()
    }
}

impl ProgressChanged<'_> {
    fn unlink_if_needed(&self) {
        let state = self.node.state.load(Ordering::Acquire);
        if state == STATE_IDLE {
            return;
        }
        if state == STATE_WOKEN_BROADCAST {
            self.node.state.store(STATE_IDLE, Ordering::Release);
            return;
        }
        let mut drop_waker = None;
        self.signal.waiters.with(|list| {
            if self.node.state.load(Ordering::Relaxed) == STATE_PARKED {
                let node_ptr = self.node.ptr();
                // SAFETY: `self.node` is pinned while linked in `list`.
                drop_waker = unsafe { list.unlink(node_ptr) };
                if list.is_empty() {
                    self.signal
                        .state
                        .fetch_and(!PROGRESS_HAS_WAITERS, Ordering::Release);
                }
            } else {
                self.node.state.store(STATE_IDLE, Ordering::Release);
            }
        });
        drop(drop_waker);
    }
}

impl Future for ProgressChanged<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.into_ref().get_ref();

        if (this.signal.state.load(Ordering::Acquire) >> PROGRESS_GEN_SHIFT) != this.mark.0 {
            this.unlink_if_needed();
            return Poll::Ready(());
        }

        let mut old_waker = None;
        let mut unlinked_waker = None;
        let mut ready = false;

        this.signal.waiters.with(|list| {
            let node_ptr = this.node.ptr();
            let current_gen = if this.node.state.load(Ordering::Relaxed) == STATE_PARKED {
                // SAFETY: `this.node` is pinned and currently linked in `list`.
                old_waker = unsafe { list.update_waker(node_ptr, cx.waker()) };
                this.signal.state.load(Ordering::Acquire) >> PROGRESS_GEN_SHIFT
            } else {
                // SAFETY: `this.node` is pinned (`ProgressChanged` is `!Unpin`
                // and `self` is `Pin`) and `Drop` unlinks before memory reuse.
                old_waker = unsafe { list.push_back(node_ptr, cx.waker().clone(), this.mark.0) };
                // Single-word modification-order handshake on `state`.
                this.signal
                    .state
                    .fetch_or(PROGRESS_HAS_WAITERS, Ordering::AcqRel)
                    >> PROGRESS_GEN_SHIFT
            };

            if current_gen != this.mark.0 {
                ready = true;
                // SAFETY: `this.node` is currently linked in `list`.
                unlinked_waker = unsafe { list.unlink(node_ptr) };
                if list.is_empty() {
                    this.signal
                        .state
                        .fetch_and(!PROGRESS_HAS_WAITERS, Ordering::Release);
                }
            }
        });

        drop(old_waker);
        drop(unlinked_waker);

        if ready {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

impl Drop for ProgressChanged<'_> {
    fn drop(&mut self) {
        self.unlink_if_needed();
    }
}

struct RawMutexLockFuture<'a> {
    mutex: &'a RawMutex,
    node: WaitNode<()>,
}

impl<'a> Future for RawMutexLockFuture<'a> {
    type Output = RawMutexLease<'a>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.into_ref().get_ref();

        match this.node.state.load(Ordering::Acquire) {
            STATE_GRANTED => {
                this.node.state.store(STATE_DONE, Ordering::Release);
                return Poll::Ready(RawMutexLease { mutex: this.mutex });
            }
            STATE_DONE => panic!("RawMutexLockFuture polled after completion"),
            STATE_IDLE => {
                if this.mutex.try_lock_raw() {
                    this.node.state.store(STATE_DONE, Ordering::Release);
                    return Poll::Ready(RawMutexLease { mutex: this.mutex });
                }
            }
            STATE_PARKED => {}
            other => panic!("unexpected RawMutex waiter node state {other}"),
        }

        let mut old_waker = None;
        let acquired = {
            let mut list = this.mutex.waiters.lock();
            match this.node.state.load(Ordering::Relaxed) {
                STATE_GRANTED => {
                    this.node.state.store(STATE_DONE, Ordering::Release);
                    true
                }
                STATE_PARKED => {
                    let node_ptr = this.node.ptr();
                    // SAFETY: `this.node` is pinned and currently linked in `list`.
                    old_waker = unsafe { list.update_waker(node_ptr, cx.waker()) };
                    false
                }
                STATE_IDLE => {
                    let mut state = this.mutex.state.load(Ordering::Acquire);
                    loop {
                        if state == 0 {
                            match this.mutex.state.compare_exchange_weak(
                                0,
                                MUTEX_LOCKED,
                                Ordering::Acquire,
                                Ordering::Acquire,
                            ) {
                                Ok(_) => {
                                    this.node.state.store(STATE_DONE, Ordering::Release);
                                    break true;
                                }
                                Err(observed) => state = observed,
                            }
                        } else {
                            if state & MUTEX_HAS_WAITERS == 0 {
                                match this.mutex.state.compare_exchange_weak(
                                    state,
                                    state | MUTEX_HAS_WAITERS,
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                ) {
                                    Ok(_) => {}
                                    Err(observed) => {
                                        state = observed;
                                        continue;
                                    }
                                }
                            }
                            let node_ptr = this.node.ptr();
                            // SAFETY: `this.node` is pinned (`RawMutexLockFuture`
                            // is `!Unpin` and `self` is `Pin`) and `Drop` unlinks
                            // or releases ownership before memory reuse.
                            old_waker = unsafe { list.push_back(node_ptr, cx.waker().clone(), ()) };
                            break false;
                        }
                    }
                }
                other => panic!("unexpected RawMutex waiter node state {other}"),
            }
        };

        drop(old_waker);

        if acquired {
            Poll::Ready(RawMutexLease { mutex: this.mutex })
        } else {
            Poll::Pending
        }
    }
}

impl Drop for RawMutexLockFuture<'_> {
    fn drop(&mut self) {
        let state = self.node.state.load(Ordering::Acquire);
        if state == STATE_IDLE || state == STATE_DONE {
            return;
        }
        if state == STATE_GRANTED {
            self.mutex.unlock_raw();
            return;
        }

        let mut drop_waker = None;
        let mut must_unlock = false;
        {
            let mut list = self.mutex.waiters.lock();
            let current = self.node.state.load(Ordering::Relaxed);
            if current == STATE_PARKED {
                let node_ptr = self.node.ptr();
                // SAFETY: `self.node` is pinned and currently linked in `list`.
                drop_waker = unsafe { list.unlink(node_ptr) };
                if list.is_empty() {
                    let _ = self.mutex.state.compare_exchange(
                        MUTEX_LOCKED | MUTEX_HAS_WAITERS,
                        MUTEX_LOCKED,
                        Ordering::Release,
                        Ordering::Relaxed,
                    );
                }
            } else if current == STATE_GRANTED {
                must_unlock = true;
            }
        }
        drop(drop_waker);
        if must_unlock {
            self.mutex.unlock_raw();
        }
    }
}

impl RawMutex {
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(0),
            waiters: SpinMutex::new(WaitList::new()),
        }
    }

    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(0),
            waiters: SpinMutex::new(WaitList::new()),
        }
    }

    #[inline]
    fn try_lock_raw(&self) -> bool {
        self.state
            .compare_exchange(0, MUTEX_LOCKED, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }

    fn unlock_raw(&self) {
        if self
            .state
            .compare_exchange(MUTEX_LOCKED, 0, Ordering::Release, Ordering::Relaxed)
            .is_ok()
        {
            return;
        }

        let waker = {
            let mut list = self.waiters.lock();
            // SAFETY: every linked node belongs to a live pinned
            // `RawMutexLockFuture` borrowing `self`; `commit` runs before
            // `list` is unlocked below.
            if let Some(deferred) = unsafe { list.pop_front_deferred() } {
                let next_state = MUTEX_LOCKED
                    | if list.is_empty() {
                        0
                    } else {
                        MUTEX_HAS_WAITERS
                    };
                // Publish lock ownership state before transitioning the
                // waiter to `STATE_GRANTED` so an immediate wake + unlock
                // always observes the updated `self.state`.
                self.state.store(next_state, Ordering::Release);
                // SAFETY: `list` is still locked so the popped node is alive.
                unsafe { deferred.commit(STATE_GRANTED) }
            } else {
                self.state.store(0, Ordering::Release);
                None
            }
        };

        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub fn try_lock(&self) -> Option<RawMutexLease<'_>> {
        self.try_lock_raw().then(|| RawMutexLease { mutex: self })
    }

    pub fn lock(&self) -> impl Future<Output = RawMutexLease<'_>> + '_ {
        RawMutexLockFuture {
            mutex: self,
            node: WaitNode::new(()),
        }
    }

    pub fn try_lock_owned(self: &Arc<Self>) -> Option<OwnedRawMutexLease> {
        self.try_lock_raw().then(|| OwnedRawMutexLease {
            mutex: Arc::clone(self),
        })
    }

    pub async fn lock_owned(self: &Arc<Self>) -> OwnedRawMutexLease {
        if let Some(lease) = self.try_lock_owned() {
            return lease;
        }
        let lease = self.lock().await;
        core::mem::forget(lease);
        OwnedRawMutexLease {
            mutex: Arc::clone(self),
        }
    }
}

impl Default for RawMutex {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for RawMutexLease<'_> {
    fn drop(&mut self) {
        self.mutex.unlock_raw();
    }
}

impl Drop for OwnedRawMutexLease {
    fn drop(&mut self) {
        self.mutex.unlock_raw();
    }
}

impl<T> Mutex<T> {
    #[cfg(not(loom))]
    pub const fn new(value: T) -> Self {
        Self {
            raw: RawMutex::new(),
            value: UnsafeCell::new(value),
        }
    }

    #[cfg(loom)]
    pub fn new(value: T) -> Self {
        Self {
            raw: RawMutex::new(),
            value: UnsafeCell::new(value),
        }
    }

    pub fn try_lock(&self) -> Option<MutexGuard<'_, T>> {
        self.raw.try_lock().map(|lease| MutexGuard {
            _lease: lease,
            value: self.value.get(),
        })
    }

    pub async fn lock(&self) -> MutexGuard<'_, T> {
        let lease = self.raw.lock().await;
        MutexGuard {
            _lease: lease,
            value: self.value.get(),
        }
    }

    pub fn get_mut(&mut self) -> &mut T {
        self.value.get_mut()
    }

    pub fn into_inner(self) -> T {
        self.value.into_inner()
    }
}

impl<T: Default> Default for Mutex<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<T> Deref for MutexGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: holding the guard means the mutex is exclusively locked.
        unsafe { &*self.value }
    }
}

impl<T> DerefMut for MutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: holding the guard means the mutex is exclusively locked.
        unsafe { &mut *self.value }
    }
}

struct RawRwLockReadFuture<'a> {
    lock: &'a RawRwLock,
    node: WaitNode<u8>,
}

impl<'a> Future for RawRwLockReadFuture<'a> {
    type Output = RawRwLockReadLease<'a>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.into_ref().get_ref();

        match this.node.state.load(Ordering::Acquire) {
            STATE_GRANTED => {
                this.node.state.store(STATE_DONE, Ordering::Release);
                return Poll::Ready(RawRwLockReadLease { lock: this.lock });
            }
            STATE_DONE => panic!("RawRwLockReadFuture polled after completion"),
            STATE_IDLE => {
                if this.lock.try_read_raw() {
                    this.node.state.store(STATE_DONE, Ordering::Release);
                    return Poll::Ready(RawRwLockReadLease { lock: this.lock });
                }
            }
            STATE_PARKED => {}
            other => panic!("unexpected RawRwLock reader node state {other}"),
        }

        let mut old_waker = None;
        let acquired = {
            let mut list = this.lock.waiters.lock();
            match this.node.state.load(Ordering::Relaxed) {
                STATE_GRANTED => {
                    this.node.state.store(STATE_DONE, Ordering::Release);
                    true
                }
                STATE_PARKED => {
                    let node_ptr = this.node.ptr();
                    // SAFETY: `this.node` is pinned and currently linked in `list`.
                    old_waker = unsafe { list.update_waker(node_ptr, cx.waker()) };
                    false
                }
                STATE_IDLE => {
                    let mut state = this.lock.state.load(Ordering::Acquire);
                    loop {
                        if state & RW_WRITER_ACTIVE == 0 && list.is_empty() {
                            let readers = state & RW_READER_MASK;
                            let next_readers = readers
                                .checked_add(1)
                                .filter(|&n| n <= RW_MAX_READERS)
                                .expect("rwlock reader count overflowed");
                            match this.lock.state.compare_exchange_weak(
                                state,
                                next_readers,
                                Ordering::Acquire,
                                Ordering::Acquire,
                            ) {
                                Ok(_) => {
                                    this.node.state.store(STATE_DONE, Ordering::Release);
                                    break true;
                                }
                                Err(observed) => state = observed,
                            }
                        } else {
                            if state & RW_HAS_WAITERS == 0 {
                                match this.lock.state.compare_exchange_weak(
                                    state,
                                    state | RW_HAS_WAITERS,
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                ) {
                                    Ok(_) => {}
                                    Err(observed) => {
                                        state = observed;
                                        continue;
                                    }
                                }
                            }
                            let node_ptr = this.node.ptr();
                            // SAFETY: `this.node` is pinned (`RawRwLockReadFuture`
                            // is `!Unpin` and `self` is `Pin`) and `Drop` unlinks
                            // or releases ownership before memory reuse.
                            old_waker = unsafe {
                                list.push_back(node_ptr, cx.waker().clone(), RW_TAG_READER)
                            };
                            break false;
                        }
                    }
                }
                other => panic!("unexpected RawRwLock reader node state {other}"),
            }
        };

        drop(old_waker);

        if acquired {
            Poll::Ready(RawRwLockReadLease { lock: this.lock })
        } else {
            Poll::Pending
        }
    }
}

impl Drop for RawRwLockReadFuture<'_> {
    fn drop(&mut self) {
        let state = self.node.state.load(Ordering::Acquire);
        if state == STATE_IDLE || state == STATE_DONE {
            return;
        }
        if state == STATE_GRANTED {
            self.lock.unlock_read_raw();
            return;
        }

        let mut drop_waker = None;
        let mut must_unlock = false;
        {
            let mut list = self.lock.waiters.lock();
            let current = self.node.state.load(Ordering::Relaxed);
            if current == STATE_PARKED {
                let node_ptr = self.node.ptr();
                // SAFETY: `self.node` is pinned and currently linked in `list`.
                drop_waker = unsafe { list.unlink(node_ptr) };
                if list.is_empty() {
                    self.lock
                        .state
                        .fetch_and(!RW_HAS_WAITERS, Ordering::Release);
                }
            } else if current == STATE_GRANTED {
                must_unlock = true;
            }
        }
        drop(drop_waker);
        if must_unlock {
            self.lock.unlock_read_raw();
        }
    }
}

struct RawRwLockWriteFuture<'a> {
    lock: &'a RawRwLock,
    node: WaitNode<u8>,
}

impl<'a> Future for RawRwLockWriteFuture<'a> {
    type Output = RawRwLockWriteLease<'a>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.into_ref().get_ref();

        match this.node.state.load(Ordering::Acquire) {
            STATE_GRANTED => {
                this.node.state.store(STATE_DONE, Ordering::Release);
                return Poll::Ready(RawRwLockWriteLease { lock: this.lock });
            }
            STATE_DONE => panic!("RawRwLockWriteFuture polled after completion"),
            STATE_IDLE => {
                if this.lock.try_write_raw() {
                    this.node.state.store(STATE_DONE, Ordering::Release);
                    return Poll::Ready(RawRwLockWriteLease { lock: this.lock });
                }
            }
            STATE_PARKED => {}
            other => panic!("unexpected RawRwLock writer node state {other}"),
        }

        let mut old_waker = None;
        let acquired = {
            let mut list = this.lock.waiters.lock();
            match this.node.state.load(Ordering::Relaxed) {
                STATE_GRANTED => {
                    this.node.state.store(STATE_DONE, Ordering::Release);
                    true
                }
                STATE_PARKED => {
                    let node_ptr = this.node.ptr();
                    // SAFETY: `this.node` is pinned and currently linked in `list`.
                    old_waker = unsafe { list.update_waker(node_ptr, cx.waker()) };
                    false
                }
                STATE_IDLE => {
                    let mut state = this.lock.state.load(Ordering::Acquire);
                    loop {
                        if state & (RW_WRITER_ACTIVE | RW_READER_MASK) == 0 && list.is_empty() {
                            match this.lock.state.compare_exchange_weak(
                                state,
                                RW_WRITER_ACTIVE,
                                Ordering::Acquire,
                                Ordering::Acquire,
                            ) {
                                Ok(_) => {
                                    this.node.state.store(STATE_DONE, Ordering::Release);
                                    break true;
                                }
                                Err(observed) => state = observed,
                            }
                        } else {
                            if state & RW_HAS_WAITERS == 0 {
                                match this.lock.state.compare_exchange_weak(
                                    state,
                                    state | RW_HAS_WAITERS,
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                ) {
                                    Ok(_) => {}
                                    Err(observed) => {
                                        state = observed;
                                        continue;
                                    }
                                }
                            }
                            let node_ptr = this.node.ptr();
                            // SAFETY: `this.node` is pinned (`RawRwLockWriteFuture`
                            // is `!Unpin` and `self` is `Pin`) and `Drop` unlinks
                            // or releases ownership before memory reuse.
                            old_waker = unsafe {
                                list.push_back(node_ptr, cx.waker().clone(), RW_TAG_WRITER)
                            };
                            break false;
                        }
                    }
                }
                other => panic!("unexpected RawRwLock writer node state {other}"),
            }
        };

        drop(old_waker);

        if acquired {
            Poll::Ready(RawRwLockWriteLease { lock: this.lock })
        } else {
            Poll::Pending
        }
    }
}

impl Drop for RawRwLockWriteFuture<'_> {
    fn drop(&mut self) {
        let state = self.node.state.load(Ordering::Acquire);
        if state == STATE_IDLE || state == STATE_DONE {
            return;
        }
        if state == STATE_GRANTED {
            self.lock.unlock_write_raw();
            return;
        }

        let mut drop_waker = None;
        let mut must_unlock = false;
        let mut may_wake_readers = false;
        {
            let mut list = self.lock.waiters.lock();
            let current = self.node.state.load(Ordering::Relaxed);
            if current == STATE_PARKED {
                let node_ptr = self.node.ptr();
                // SAFETY: `self.node` is pinned and currently linked in `list`.
                drop_waker = unsafe { list.unlink(node_ptr) };
                if list.is_empty() {
                    self.lock
                        .state
                        .fetch_and(!RW_HAS_WAITERS, Ordering::Release);
                } else {
                    // SAFETY: every linked node in `list` is alive until unlinked.
                    may_wake_readers = unsafe { list.peek_front_tag() } == Some(RW_TAG_READER);
                }
            } else if current == STATE_GRANTED {
                must_unlock = true;
            }
        }
        drop(drop_waker);
        if must_unlock {
            self.lock.unlock_write_raw();
        } else if may_wake_readers {
            // Removing a waiting writer at the head may unblock leading readers
            // queued behind it while shared readers already hold the lock.
            self.lock.dispatch_waiters(false);
        }
    }
}

impl RawRwLock {
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            state: AtomicUsize::new(0),
            waiters: SpinMutex::new(WaitList::new()),
        }
    }

    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            state: AtomicUsize::new(0),
            waiters: SpinMutex::new(WaitList::new()),
        }
    }

    #[inline]
    fn try_read_raw(&self) -> bool {
        let prev = self.state.fetch_add(1, Ordering::Acquire);
        if prev & (RW_WRITER_ACTIVE | RW_HAS_WAITERS) == 0 {
            if prev >= RW_MAX_READERS {
                self.rollback_speculative_read();
                panic!("rwlock reader count overflowed");
            }
            return true;
        }
        self.rollback_speculative_read();
        false
    }

    #[cold]
    fn rollback_speculative_read(&self) {
        let prev = self.state.fetch_sub(1, Ordering::Release);
        debug_assert!(
            prev & RW_READER_MASK != 0,
            "rwlock speculative read rollback underflow"
        );
        if prev == (1 | RW_HAS_WAITERS) {
            self.dispatch_waiters(false);
        }
    }

    #[inline]
    fn try_write_raw(&self) -> bool {
        self.state
            .compare_exchange(0, RW_WRITER_ACTIVE, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }

    fn unlock_read_raw(&self) {
        let prev = self.state.fetch_sub(1, Ordering::Release);
        debug_assert!(prev & RW_READER_MASK != 0, "rwlock read unlock underflow");
        if prev == (1 | RW_HAS_WAITERS) {
            self.dispatch_waiters(false);
        }
    }

    fn unlock_write_raw(&self) {
        if self
            .state
            .compare_exchange(RW_WRITER_ACTIVE, 0, Ordering::Release, Ordering::Relaxed)
            .is_ok()
        {
            return;
        }
        self.dispatch_waiters(true);
    }

    fn dispatch_waiters(&self, mut releasing_writer: bool) {
        let mut batch: [Option<Waker>; WAKE_BATCH] = [const { None }; WAKE_BATCH];
        loop {
            let mut count = 0usize;
            let mut continue_readers = false;

            {
                let mut list = self.waiters.lock();
                let cur = self.state.load(Ordering::Acquire);

                if !releasing_writer && cur & RW_WRITER_ACTIVE != 0 {
                    if list.is_empty() && cur & RW_HAS_WAITERS != 0 {
                        self.state.fetch_and(!RW_HAS_WAITERS, Ordering::Release);
                    }
                    break;
                }

                // SAFETY: every linked node belongs to a live pinned read or
                // write future borrowing `self`.
                let head_tag = unsafe { list.peek_front_tag() };
                match head_tag {
                    None => {
                        if releasing_writer {
                            // Clear writer + waiters bits without clobbering any
                            // concurrent speculative reader increment in
                            // `RW_READER_MASK`.
                            self.state
                                .fetch_and(!(RW_WRITER_ACTIVE | RW_HAS_WAITERS), Ordering::Release);
                        } else if cur & RW_HAS_WAITERS != 0 {
                            self.state.fetch_and(!RW_HAS_WAITERS, Ordering::Release);
                        }
                        break;
                    }
                    Some(RW_TAG_WRITER) => {
                        let next_flags =
                            RW_WRITER_ACTIVE | if list.len() == 1 { 0 } else { RW_HAS_WAITERS };
                        if releasing_writer {
                            // `RW_WRITER_ACTIVE` stays set across direct writer
                            // handoff; only clear `RW_HAS_WAITERS` if this is
                            // the last waiter so any speculative reader
                            // increment is preserved.
                            if list.len() == 1 {
                                self.state.fetch_and(!RW_HAS_WAITERS, Ordering::Release);
                            }
                        } else if self
                            .state
                            .compare_exchange(
                                RW_HAS_WAITERS,
                                next_flags,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            )
                            .is_err()
                        {
                            // A real or speculative reader currently holds a
                            // count; its unlock or rollback will observe
                            // `1 | RW_HAS_WAITERS` and re-enter dispatch.
                            break;
                        }
                        // SAFETY: `peek_front_tag` confirmed a live head writer;
                        // `commit` runs before `list` is unlocked below.
                        let deferred = unsafe { list.pop_front_deferred() }
                            .expect("peek_front_tag confirmed a head writer");
                        // SAFETY: `list` is still locked so the popped node is alive.
                        batch[0] = unsafe { deferred.commit(STATE_GRANTED) };
                        count = 1;
                    }
                    Some(_) => {
                        let mut deferred_batch: [Option<DeferredWake<u8>>; WAKE_BATCH] =
                            [const { None }; WAKE_BATCH];
                        while count < WAKE_BATCH {
                            // SAFETY: every linked node in `list` is alive.
                            if unsafe { list.peek_front_tag() } != Some(RW_TAG_READER) {
                                break;
                            }
                            // SAFETY: `peek_front_tag` confirmed a live head reader;
                            // every deferred wake is committed before `list` unlocks.
                            deferred_batch[count] = unsafe { list.pop_front_deferred() };
                            count += 1;
                        }
                        let more_waiters = !list.is_empty();
                        // SAFETY: every linked node in `list` is alive.
                        continue_readers = unsafe { list.peek_front_tag() } == Some(RW_TAG_READER);
                        let waiters_bit = if more_waiters { RW_HAS_WAITERS } else { 0 };
                        // Account all newly granted readers in `self.state`
                        // BEFORE setting `STATE_GRANTED` on their nodes while
                        // preserving any concurrent speculative reader count.
                        let mut state = self.state.load(Ordering::Acquire);
                        loop {
                            let readers = state & RW_READER_MASK;
                            let next_readers = readers
                                .checked_add(count)
                                .filter(|&n| n <= RW_MAX_READERS)
                                .expect("rwlock reader count overflowed");
                            match self.state.compare_exchange_weak(
                                state,
                                next_readers | waiters_bit,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            ) {
                                Ok(_) => break,
                                Err(observed) => state = observed,
                            }
                        }
                        for i in 0..count {
                            if let Some(deferred) = deferred_batch[i].take() {
                                // SAFETY: `list` is still locked so the popped node is alive.
                                batch[i] = unsafe { deferred.commit(STATE_GRANTED) };
                            }
                        }
                    }
                }
            }

            releasing_writer = false;

            for slot in batch[..count].iter_mut() {
                if let Some(waker) = slot.take() {
                    waker.wake();
                }
            }

            if !continue_readers {
                break;
            }
        }
    }

    pub fn try_read(&self) -> Option<RawRwLockReadLease<'_>> {
        self.try_read_raw()
            .then(|| RawRwLockReadLease { lock: self })
    }

    pub fn read(&self) -> impl Future<Output = RawRwLockReadLease<'_>> + '_ {
        RawRwLockReadFuture {
            lock: self,
            node: WaitNode::new(RW_TAG_READER),
        }
    }

    pub fn try_read_owned(self: &Arc<Self>) -> Option<OwnedRawRwLockReadLease> {
        self.try_read_raw().then(|| OwnedRawRwLockReadLease {
            lock: Arc::clone(self),
        })
    }

    pub async fn read_owned(self: &Arc<Self>) -> OwnedRawRwLockReadLease {
        if let Some(lease) = self.try_read_owned() {
            return lease;
        }
        let lease = self.read().await;
        core::mem::forget(lease);
        OwnedRawRwLockReadLease {
            lock: Arc::clone(self),
        }
    }

    pub fn try_write(&self) -> Option<RawRwLockWriteLease<'_>> {
        self.try_write_raw()
            .then(|| RawRwLockWriteLease { lock: self })
    }

    pub fn write(&self) -> impl Future<Output = RawRwLockWriteLease<'_>> + '_ {
        RawRwLockWriteFuture {
            lock: self,
            node: WaitNode::new(RW_TAG_WRITER),
        }
    }

    pub fn try_write_owned(self: &Arc<Self>) -> Option<OwnedRawRwLockWriteLease> {
        self.try_write_raw().then(|| OwnedRawRwLockWriteLease {
            lock: Arc::clone(self),
        })
    }

    pub async fn write_owned(self: &Arc<Self>) -> OwnedRawRwLockWriteLease {
        if let Some(lease) = self.try_write_owned() {
            return lease;
        }
        let lease = self.write().await;
        core::mem::forget(lease);
        OwnedRawRwLockWriteLease {
            lock: Arc::clone(self),
        }
    }
}

impl Default for RawRwLock {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for RawRwLockReadLease<'_> {
    fn drop(&mut self) {
        self.lock.unlock_read_raw();
    }
}

impl Drop for OwnedRawRwLockReadLease {
    fn drop(&mut self) {
        self.lock.unlock_read_raw();
    }
}

impl Drop for RawRwLockWriteLease<'_> {
    fn drop(&mut self) {
        self.lock.unlock_write_raw();
    }
}

impl Drop for OwnedRawRwLockWriteLease {
    fn drop(&mut self) {
        self.lock.unlock_write_raw();
    }
}

impl<T> RwLock<T> {
    #[cfg(not(loom))]
    pub const fn new(value: T) -> Self {
        Self {
            raw: RawRwLock::new(),
            value: UnsafeCell::new(value),
        }
    }

    #[cfg(loom)]
    pub fn new(value: T) -> Self {
        Self {
            raw: RawRwLock::new(),
            value: UnsafeCell::new(value),
        }
    }

    pub fn try_read(&self) -> Option<RwLockReadGuard<'_, T>> {
        self.raw.try_read().map(|lease| RwLockReadGuard {
            _lease: lease,
            value: self.value.get().cast_const(),
        })
    }

    pub async fn read(&self) -> RwLockReadGuard<'_, T> {
        let lease = self.raw.read().await;
        RwLockReadGuard {
            _lease: lease,
            value: self.value.get().cast_const(),
        }
    }

    pub fn try_write(&self) -> Option<RwLockWriteGuard<'_, T>> {
        self.raw.try_write().map(|lease| RwLockWriteGuard {
            _lease: lease,
            value: self.value.get(),
        })
    }

    pub async fn write(&self) -> RwLockWriteGuard<'_, T> {
        let lease = self.raw.write().await;
        RwLockWriteGuard {
            _lease: lease,
            value: self.value.get(),
        }
    }

    pub fn get_mut(&mut self) -> &mut T {
        self.value.get_mut()
    }

    pub fn into_inner(self) -> T {
        self.value.into_inner()
    }
}

impl<T: Default> Default for RwLock<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<T> Deref for RwLockReadGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: holding the guard means the rwlock is held for shared reading.
        unsafe { &*self.value }
    }
}

impl<T> Deref for RwLockWriteGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: holding the guard means the rwlock is held exclusively.
        unsafe { &*self.value }
    }
}

impl<T> DerefMut for RwLockWriteGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: holding the guard means the rwlock is held exclusively.
        unsafe { &mut *self.value }
    }
}

// SAFETY: `Mutex<T>` owns `T` via `UnsafeCell<T>` and `RawMutex` is `Send`,
// so transferring ownership across threads is sound when `T: Send`.
unsafe impl<T: Send> Send for Mutex<T> {}
// SAFETY: `&Mutex<T>` only grants access to `T` via `MutexGuard`, which holds an
// exclusive `RawMutexLease`, ensuring mutually exclusive access across threads
// and happens-before synchronization when `T: Send`.
unsafe impl<T: Send> Sync for Mutex<T> {}

// SAFETY: `RwLock<T>` owns `T` via `UnsafeCell<T>` and `RawRwLock` is `Send`,
// so transferring ownership across threads is sound when `T: Send`.
unsafe impl<T: Send> Send for RwLock<T> {}
// SAFETY: `&RwLock<T>` gates shared `&T` access behind `RwLockReadGuard` (requiring
// `T: Sync`) and exclusive `&mut T` access behind `RwLockWriteGuard` (requiring `T: Send`),
// synchronized by `RawRwLock`.
unsafe impl<T: Send + Sync> Sync for RwLock<T> {}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::future::Future;
    use core::pin::{Pin, pin};
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use core::task::{Context, Poll, Waker};

    use futures_lite::future::{block_on, poll_once, yield_now, zip};

    use super::{Mutex, Notify, ProgressSignal, RawMutex, RawRwLock, RwLock};
    use crate::test_interrupt_mask::{current_thread_mask_calls, current_thread_mask_depth};

    struct CountingWaker {
        wakes: AtomicUsize,
        saw_masked_on_wake: AtomicBool,
    }

    impl CountingWaker {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                wakes: AtomicUsize::new(0),
                saw_masked_on_wake: AtomicBool::new(false),
            })
        }

        fn count(&self) -> usize {
            self.wakes.load(Ordering::Acquire)
        }
    }

    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            if current_thread_mask_depth() != 0 {
                self.saw_masked_on_wake.store(true, Ordering::Release);
            }
            self.wakes.fetch_add(1, Ordering::AcqRel);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            if current_thread_mask_depth() != 0 {
                self.saw_masked_on_wake.store(true, Ordering::Release);
            }
            self.wakes.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Polls `future` once, reporting whether it finished.
    fn poll_pinned(future: Pin<&mut impl Future<Output = ()>>) -> bool {
        let waker = Waker::noop();
        let mut context = Context::from_waker(waker);
        matches!(future.poll(&mut context), Poll::Ready(()))
    }

    fn poll_pinned_with(future: Pin<&mut impl Future<Output = ()>>, waker: &Waker) -> bool {
        let mut context = Context::from_waker(waker);
        matches!(future.poll(&mut context), Poll::Ready(()))
    }

    /// One signal releases every parked waiter, which is the whole
    /// reason a shard arrival cannot be a permit-based `Notify`: a
    /// shard routinely has several operations waiting on it at once and
    /// a permit would wake exactly one of them.
    #[test]
    fn progress_signal_releases_every_waiter() {
        let signal = ProgressSignal::new();
        let first = signal.mark();
        let second = signal.mark();
        signal.signal();

        block_on(zip(signal.changed(first), signal.changed(second)));
    }

    /// A signal raised between the caller's inspection and its park is
    /// the race the mark exists to close.
    #[test]
    fn progress_signal_marked_before_the_signal_does_not_park() {
        let signal = ProgressSignal::new();
        let mark = signal.mark();
        signal.signal();

        block_on(signal.changed(mark));
    }

    #[test]
    fn progress_signal_without_a_signal_stays_pending() {
        let signal = ProgressSignal::new();
        let mark = signal.mark();

        assert!(block_on(poll_once(signal.changed(mark))).is_none());
    }

    #[test]
    fn progress_signal_uncontended_does_not_mask_and_contended_wakes_unmasked() {
        let signal = ProgressSignal::new();
        let before = current_thread_mask_calls();
        signal.signal();
        assert_eq!(
            current_thread_mask_calls(),
            before,
            "uncontended ProgressSignal::signal must stay lock-free"
        );

        let mark = signal.mark();
        let counter = CountingWaker::new();
        let waker = Waker::from(counter.clone());
        let mut wait = pin!(signal.changed(mark));
        assert!(!poll_pinned_with(wait.as_mut(), &waker));

        let before_wake = current_thread_mask_calls();
        signal.signal();
        assert!(
            current_thread_mask_calls() > before_wake,
            "contended ProgressSignal::signal must mask local interrupts around its waiter list"
        );
        assert_eq!(counter.count(), 1);
        assert!(
            !counter.saw_masked_on_wake.load(Ordering::Acquire),
            "Waker::wake must run after releasing the IRQ-safe lock"
        );
        assert!(poll_pinned_with(wait.as_mut(), &waker));
    }

    #[test]
    fn notify_preserves_signal_sent_before_await() {
        let notify = Notify::new();
        notify.notify_one();
        block_on(notify.notified());
    }

    #[test]
    fn notify_wakes_async_waiter() {
        let notify = Arc::new(Notify::new());
        let ready = Arc::new(AtomicBool::new(false));
        let notify_thread = notify.clone();
        let ready_thread = ready.clone();

        let thread = std::thread::spawn(move || {
            while !ready_thread.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            notify_thread.notify_one();
        });

        block_on(async {
            ready.store(true, Ordering::Release);
            notify.notified().await;
        });

        thread
            .join()
            .unwrap_or_else(|_| panic!("notify helper thread panicked unexpectedly"));
    }

    #[test]
    fn notify_count_preserves_multiple_permits() {
        let notify = Notify::new();
        notify.notify_count(2);
        block_on(async {
            notify.notified().await;
            notify.notified().await;
        });
    }

    /// Regression for #612: two `notify_one` calls before either parked waiter
    /// is polled must wake *both* parked waiters, not only the first.
    #[test]
    fn stacked_notify_one_wakes_every_parked_waiter() {
        let notify = Notify::new();
        let w1 = CountingWaker::new();
        let w2 = CountingWaker::new();
        let waker1 = Waker::from(w1.clone());
        let waker2 = Waker::from(w2.clone());

        let mut first = pin!(notify.notified());
        let mut second = pin!(notify.notified());
        assert!(!poll_pinned_with(first.as_mut(), &waker1));
        assert!(!poll_pinned_with(second.as_mut(), &waker2));

        notify.notify_one();
        notify.notify_one();

        assert_eq!(w1.count(), 1, "first parked waiter must be woken");
        assert_eq!(w2.count(), 1, "second parked waiter must also be woken");
        assert!(!w1.saw_masked_on_wake.load(Ordering::Acquire));
        assert!(!w2.saw_masked_on_wake.load(Ordering::Acquire));

        assert!(poll_pinned_with(first.as_mut(), &waker1));
        assert!(poll_pinned_with(second.as_mut(), &waker2));
        assert_eq!(notify.permit_count(), 0);
    }

    /// Same regression for `NotifyWaiter` (`poll_notified`) and mixed
    /// `notify_count` bursts.
    #[test]
    fn stacked_notify_count_wakes_parked_notify_waiters() {
        let notify = Notify::new();
        let wakers: Vec<_> = (0..4).map(|_| CountingWaker::new()).collect();
        let std_wakers: Vec<_> = wakers.iter().cloned().map(Waker::from).collect();
        let mut waiters: Vec<_> = (0..4).map(|_| notify.waiter()).collect();

        for (waiter, waker) in waiters.iter_mut().zip(std_wakers.iter()) {
            let mut cx = Context::from_waker(waker);
            assert!(notify.poll_notified(&mut cx, waiter).is_pending());
        }

        notify.notify_count(1);
        notify.notify_count(2);
        notify.notify_one();

        for (idx, counter) in wakers.iter().enumerate() {
            assert_eq!(counter.count(), 1, "waiter {idx} must have been woken");
            assert!(!counter.saw_masked_on_wake.load(Ordering::Acquire));
        }

        for (waiter, waker) in waiters.iter_mut().zip(std_wakers.iter()) {
            let mut cx = Context::from_waker(waker);
            assert!(notify.poll_notified(&mut cx, waiter).is_ready());
        }
        assert_eq!(notify.permit_count(), 0);
    }

    /// If a woken waiter is dropped before claiming its permit, the wake must
    /// forward to another parked waiter so the banked permit is not stranded.
    #[test]
    fn dropping_a_woken_waiter_forwards_the_permit_wake() {
        let notify = Notify::new();
        let w1 = CountingWaker::new();
        let w2 = CountingWaker::new();
        let waker1 = Waker::from(w1.clone());
        let waker2 = Waker::from(w2.clone());

        let mut second = pin!(notify.notified());
        {
            let mut first = pin!(notify.notified());
            assert!(!poll_pinned_with(first.as_mut(), &waker1));
            assert!(!poll_pinned_with(second.as_mut(), &waker2));

            notify.notify_one();
            assert_eq!(w1.count(), 1);
            assert_eq!(w2.count(), 0);
            // `first` drops here without polling and without consuming the permit.
        }

        assert_eq!(
            w2.count(),
            1,
            "dropping the woken waiter must forward the wake to the remaining parked waiter"
        );
        assert!(poll_pinned_with(second.as_mut(), &waker2));
        assert_eq!(notify.permit_count(), 0);
    }

    /// Dropping parked futures unlinks them cleanly without leaving dead nodes
    /// behind or stealing wakes from live waiters.
    #[test]
    fn dropping_parked_waiters_does_not_steal_subsequent_wakes() {
        let notify = Notify::new();
        let live_counter = CountingWaker::new();
        let live_waker = Waker::from(live_counter.clone());

        let mut live = pin!(notify.notified());
        {
            let mut dropped_a = pin!(notify.notified());
            let mut dropped_b = pin!(notify.notified());
            assert!(!poll_pinned(dropped_a.as_mut()));
            assert!(!poll_pinned_with(live.as_mut(), &live_waker));
            assert!(!poll_pinned(dropped_b.as_mut()));
            assert_eq!(notify.waiters.with(|list| list.len()), 3);
            assert_ne!(
                notify.permits.load(Ordering::Acquire) & super::NOTIFY_HAS_INLINE_PERMIT,
                0
            );
            assert_ne!(
                notify.generation.load(Ordering::Acquire) & super::NOTIFY_HAS_INLINE_GEN,
                0
            );
        }

        assert_eq!(notify.waiters.with(|list| list.len()), 1);
        notify.notify_one();
        assert_eq!(live_counter.count(), 1);
        assert!(poll_pinned_with(live.as_mut(), &live_waker));
        assert_eq!(notify.waiters.with(|list| list.len()), 0);
        assert_eq!(
            notify.permits.load(Ordering::Acquire) & super::NOTIFY_HAS_INLINE_PERMIT,
            0
        );
        assert_eq!(
            notify.generation.load(Ordering::Acquire) & super::NOTIFY_HAS_INLINE_GEN,
            0
        );
    }

    /// A `NotifyWaiter` that outlives its `Notify` drops cleanly without
    /// touching the freed `Notify`.
    #[test]
    fn notify_waiter_outliving_notify_drops_cleanly() {
        let mut waiter = {
            let notify = Notify::new();
            let mut w = notify.waiter();
            let mut cx = Context::from_waker(Waker::noop());
            assert!(notify.poll_notified(&mut cx, &mut w).is_pending());
            w
        };
        // Moving and dropping `waiter` after `notify` is gone must be safe.
        let moved = &mut waiter;
        let _ = moved;
        drop(waiter);
    }

    /// Uncontended notify stays lock-free (no interrupt mask calls); contended
    /// notify masks local interrupts only around the waiter list and unmasks
    /// before invoking `Waker::wake`.
    #[test]
    fn notify_uncontended_is_lock_free_and_contended_masks_local_irqs() {
        let notify = Notify::new();
        let before = current_thread_mask_calls();
        notify.notify_one();
        notify.notify_all();
        assert_eq!(
            current_thread_mask_calls(),
            before,
            "uncontended Notify must not take any lock or mask interrupts"
        );
        // Drain the banked permit.
        assert!(poll_pinned(pin!(notify.notified())));

        let counter = CountingWaker::new();
        let waker = Waker::from(counter.clone());
        let mut wait = pin!(notify.notified());
        assert!(!poll_pinned_with(wait.as_mut(), &waker));

        let before_wake = current_thread_mask_calls();
        notify.notify_one();
        assert!(current_thread_mask_calls() > before_wake);
        assert_eq!(counter.count(), 1);
        assert!(!counter.saw_masked_on_wake.load(Ordering::Acquire));
        assert!(poll_pinned_with(wait.as_mut(), &waker));
    }

    /// A broadcast is delivered to every wait that exists, not to one
    /// of them: the waiters on a socket's readiness, an eventfd, or a
    /// futex key are all parked on the same signal at once.
    #[test]
    fn notify_all_releases_every_registered_waiter() {
        let notify = Notify::new();
        let mut first = pin!(notify.notified());
        let mut second = pin!(notify.notified());
        assert!(!poll_pinned(first.as_mut()));
        assert!(!poll_pinned(second.as_mut()));

        notify.notify_all();

        assert!(poll_pinned(first.as_mut()));
        assert!(poll_pinned(second.as_mut()));
    }

    /// Broadcast batching must release more than `WAKE_BATCH` parked waiters.
    #[test]
    fn notify_all_releases_more_than_one_batch_of_waiters() {
        const COUNT: usize = 40;
        let notify = Notify::new();
        let counters: Vec<_> = (0..COUNT).map(|_| CountingWaker::new()).collect();
        let wakers: Vec<_> = counters.iter().cloned().map(Waker::from).collect();
        let mut futures: Vec<_> = (0..COUNT).map(|_| Box::pin(notify.notified())).collect();

        for (fut, waker) in futures.iter_mut().zip(wakers.iter()) {
            assert!(!poll_pinned_with(fut.as_mut(), waker));
        }

        notify.notify_all();

        for (idx, counter) in counters.iter().enumerate() {
            assert_eq!(counter.count(), 1, "waiter {idx} was not woken");
            assert!(!counter.saw_masked_on_wake.load(Ordering::Acquire));
        }
        for (fut, waker) in futures.iter_mut().zip(wakers.iter()) {
            assert!(poll_pinned_with(fut.as_mut(), waker));
        }
    }

    /// The defect this primitive was fixed for: a broadcast that banked
    /// permits left every later wait instantly ready, so a
    /// `loop { work(); notified().await }` consumer stopped returning
    /// `Pending` and its processor stopped polling anything else.
    #[test]
    fn a_wait_that_follows_notify_all_still_parks() {
        let notify = Notify::new();
        notify.notify_all();

        let mut waiter = pin!(notify.notified());
        assert!(!poll_pinned(waiter.as_mut()));
        assert_eq!(notify.permit_count(), 0);

        // And the same holds for every wait after that one.
        notify.notify_all();
        assert!(poll_pinned(waiter.as_mut()));
        assert!(!poll_pinned(pin!(notify.notified())));
    }

    /// Arming before testing the published state is the discipline a
    /// broadcast asks of its callers: the wait is created, the state is
    /// read, and a broadcast in between still completes the wait.
    #[test]
    fn a_notify_all_between_arming_and_parking_is_not_lost() {
        let notify = Notify::new();
        let mut waiter = pin!(notify.notified());
        notify.notify_all();

        assert!(poll_pinned(waiter.as_mut()));
    }

    /// A permit belongs to one wait. A broadcast must not consume it and
    /// a second wait must not claim it twice.
    #[test]
    fn a_stored_permit_is_consumed_exactly_once() {
        let notify = Notify::new();
        notify.notify_one();

        assert!(poll_pinned(pin!(notify.notified())));
        assert_eq!(notify.permit_count(), 0);
        assert!(!poll_pinned(pin!(notify.notified())));

        // A broadcast releases the armed wait without spending the
        // permit that a later wait is owed.
        notify.notify_one();
        let mut armed = pin!(notify.notified());
        notify.notify_all();
        assert!(poll_pinned(armed.as_mut()));
        assert_eq!(notify.permit_count(), 1);
        assert!(poll_pinned(pin!(notify.notified())));
        assert_eq!(notify.permit_count(), 0);
    }

    /// One broadcast has to release waiters parked on other processors,
    /// which is the case a single-threaded poll test cannot cover: each
    /// waiter here is parked by its own executor on its own thread.
    #[test]
    fn notify_all_releases_waiters_on_other_processors() {
        const WAITERS: usize = 4;

        let notify = Arc::new(Notify::new());
        let armed = Arc::new(AtomicUsize::new(0));
        let woken = Arc::new(AtomicUsize::new(0));

        let threads: Vec<_> = (0..WAITERS)
            .map(|_| {
                let notify = notify.clone();
                let armed = armed.clone();
                let woken = woken.clone();
                std::thread::spawn(move || {
                    block_on(async {
                        // Arm, then publish that this waiter is armed:
                        // the broadcast below is raised only once, so a
                        // waiter that armed late would never be woken.
                        let wait = notify.notified();
                        armed.fetch_add(1, Ordering::AcqRel);
                        wait.await;
                    });
                    woken.fetch_add(1, Ordering::AcqRel);
                })
            })
            .collect();

        while armed.load(Ordering::Acquire) != WAITERS {
            std::thread::yield_now();
        }
        notify.notify_all();

        for thread in threads {
            thread
                .join()
                .unwrap_or_else(|_| panic!("notify waiter thread panicked unexpectedly"));
        }

        assert_eq!(woken.load(Ordering::Acquire), WAITERS);
        assert_eq!(notify.permit_count(), 0);
    }

    /// Concurrent multi-threaded permit delivery: `N` threads each await one
    /// permit while the producer issues `N` `notify_one` calls without lost
    /// wakes.
    #[test]
    fn concurrent_notify_one_permits_never_lose_a_wake() {
        const ROUNDS: usize = if cfg!(miri) { 6 } else { 64 };
        const WAITERS: usize = 4;

        for _ in 0..ROUNDS {
            let notify = Arc::new(Notify::new());
            let completed = Arc::new(AtomicUsize::new(0));

            let threads: Vec<_> = (0..WAITERS)
                .map(|_| {
                    let notify = notify.clone();
                    let completed = completed.clone();
                    std::thread::spawn(move || {
                        block_on(notify.notified());
                        completed.fetch_add(1, Ordering::AcqRel);
                    })
                })
                .collect();

            for _ in 0..WAITERS {
                notify.notify_one();
            }

            for thread in threads {
                thread
                    .join()
                    .unwrap_or_else(|_| panic!("concurrent permit waiter panicked"));
            }

            assert_eq!(completed.load(Ordering::Acquire), WAITERS);
            assert_eq!(notify.permit_count(), 0);
        }
    }

    #[test]
    fn notify_one_coalesced_keeps_one_pending_permit() {
        let notify = Notify::new();
        notify.notify_one_coalesced();
        notify.notify_one_coalesced();
        assert_eq!(notify.permit_count(), 1);

        block_on(notify.notified());
        assert_eq!(notify.permit_count(), 0);
    }

    #[test]
    fn notify_one_coalesced_with_two_parked_waiters_wakes_only_one() {
        let notify = Notify::new();
        let w1 = CountingWaker::new();
        let w2 = CountingWaker::new();
        let waker1 = Waker::from(w1.clone());
        let waker2 = Waker::from(w2.clone());

        let mut first = pin!(notify.notified());
        let mut second = pin!(notify.notified());
        assert!(!poll_pinned_with(first.as_mut(), &waker1));
        assert!(!poll_pinned_with(second.as_mut(), &waker2));

        notify.notify_one_coalesced();
        notify.notify_one_coalesced();

        assert_eq!(notify.permit_count(), 1);
        assert_eq!(w1.count(), 1);
        assert_eq!(w2.count(), 0);
        assert!(poll_pinned_with(first.as_mut(), &waker1));
        assert!(!poll_pinned_with(second.as_mut(), &waker2));
    }

    #[test]
    fn raw_mutex_supports_owned_leases() {
        block_on(async {
            let mutex = Arc::new(RawMutex::new());
            let first = mutex.lock_owned().await;
            let release = async move {
                yield_now().await;
                drop(first);
            };
            let acquire = {
                let mutex = mutex.clone();
                async move {
                    let second = mutex.lock_owned().await;
                    drop(second);
                }
            };

            zip(release, acquire).await;
        });
    }

    #[test]
    fn raw_mutex_cancel_after_grant_hands_off_to_next_waiter() {
        let mutex = RawMutex::new();
        let lease = mutex.try_lock().expect("uncontended lock must succeed");

        let w1 = CountingWaker::new();
        let w2 = CountingWaker::new();
        let waker1 = Waker::from(w1.clone());
        let waker2 = Waker::from(w2.clone());

        let mut second = pin!(mutex.lock());
        {
            let mut first = pin!(mutex.lock());
            let mut cx1 = Context::from_waker(&waker1);
            let mut cx2 = Context::from_waker(&waker2);
            assert!(first.as_mut().poll(&mut cx1).is_pending());
            assert!(second.as_mut().poll(&mut cx2).is_pending());

            // Unlock grants ownership to `first`.
            drop(lease);
            assert_eq!(w1.count(), 1);
            assert_eq!(w2.count(), 0);
            // Dropping `first` before polling must pass ownership to `second`.
        }

        assert_eq!(w2.count(), 1);
        let mut cx2 = Context::from_waker(&waker2);
        assert!(second.as_mut().poll(&mut cx2).is_ready());
        assert!(mutex.try_lock().is_some());
    }

    #[test]
    fn mutex_serializes_async_tasks() {
        block_on(async {
            let value = Arc::new(Mutex::new(Vec::new()));
            let left = {
                let value = value.clone();
                async move {
                    let mut guard = value.lock().await;
                    guard.push(1);
                    yield_now().await;
                    guard.push(3);
                }
            };
            let right = {
                let value = value.clone();
                async move {
                    yield_now().await;
                    let mut guard = value.lock().await;
                    guard.push(2);
                }
            };

            zip(left, right).await;

            let guard = value.lock().await;
            assert_eq!(&*guard, &[1, 3, 2]);
        });
    }

    #[test]
    fn rwlock_blocks_new_readers_while_writer_waits() {
        block_on(async {
            let lock = Arc::new(RwLock::new(5usize));
            let order = Arc::new(std::sync::Mutex::new(Vec::new()));

            let first_reader = {
                let lock = lock.clone();
                let order = order.clone();
                async move {
                    let reader = lock.read().await;
                    order.lock().unwrap().push("reader-1-acquired");
                    yield_now().await;
                    yield_now().await;
                    drop(reader);
                    order.lock().unwrap().push("reader-1-dropped");
                }
            };

            let writer = {
                let lock = lock.clone();
                let order = order.clone();
                async move {
                    yield_now().await;
                    let mut writer = lock.write().await;
                    order.lock().unwrap().push("writer-acquired");
                    *writer = 9;
                    yield_now().await;
                    drop(writer);
                    order.lock().unwrap().push("writer-dropped");
                }
            };

            let second_reader = {
                let lock = lock.clone();
                let order = order.clone();
                async move {
                    yield_now().await;
                    yield_now().await;
                    let reader = lock.read().await;
                    order.lock().unwrap().push("reader-2-acquired");
                    assert_eq!(*reader, 9);
                }
            };

            zip(first_reader, zip(writer, second_reader)).await;

            let order = order.lock().unwrap().clone();
            assert_eq!(
                order,
                vec![
                    "reader-1-acquired",
                    "reader-1-dropped",
                    "writer-acquired",
                    "writer-dropped",
                    "reader-2-acquired",
                ]
            );
        });
    }

    /// Cancelling a queued writer while readers hold the lock must unblock
    /// readers that were waiting behind that writer.
    #[test]
    fn rwlock_cancelling_waiting_writer_unblocks_queued_readers() {
        let lock = RawRwLock::new();
        let active_reader = lock.try_read().expect("initial read lock must succeed");

        let wr = CountingWaker::new();
        let rd = CountingWaker::new();
        let writer_waker = Waker::from(wr.clone());
        let reader_waker = Waker::from(rd.clone());

        let mut queued_reader = pin!(lock.read());
        {
            let mut queued_writer = pin!(lock.write());
            let mut wcx = Context::from_waker(&writer_waker);
            let mut rcx = Context::from_waker(&reader_waker);
            assert!(queued_writer.as_mut().poll(&mut wcx).is_pending());
            assert!(queued_reader.as_mut().poll(&mut rcx).is_pending());
            assert_eq!(rd.count(), 0);
            // Dropping the waiting writer unblocks `queued_reader` immediately.
        }

        assert_eq!(rd.count(), 1);
        let mut rcx = Context::from_waker(&reader_waker);
        let second_reader = match queued_reader.as_mut().poll(&mut rcx) {
            Poll::Ready(lease) => lease,
            Poll::Pending => panic!("queued reader should acquire once waiting writer cancels"),
        };
        drop(second_reader);
        drop(active_reader);
        assert!(lock.try_write().is_some());
    }

    /// Writer unlock must wake more than `WAKE_BATCH` consecutive leading
    /// readers without allocating.
    #[test]
    fn rwlock_writer_unlock_wakes_many_leading_readers() {
        const READERS: usize = 40;
        let lock = RawRwLock::new();
        let writer = lock.try_write().expect("initial write lock must succeed");

        let counters: Vec<_> = (0..READERS).map(|_| CountingWaker::new()).collect();
        let wakers: Vec<_> = counters.iter().cloned().map(Waker::from).collect();
        let mut futures: Vec<_> = (0..READERS).map(|_| Box::pin(lock.read())).collect();

        for (fut, waker) in futures.iter_mut().zip(wakers.iter()) {
            let mut cx = Context::from_waker(waker);
            assert!(fut.as_mut().poll(&mut cx).is_pending());
        }

        drop(writer);

        let mut leases = Vec::with_capacity(READERS);
        for (idx, (fut, waker)) in futures.iter_mut().zip(wakers.iter()).enumerate() {
            assert_eq!(counters[idx].count(), 1, "reader {idx} was not woken");
            let mut cx = Context::from_waker(waker);
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(lease) => leases.push(lease),
                Poll::Pending => panic!("reader {idx} should be ready after writer unlock"),
            }
        }
        assert!(lock.try_write().is_none());
        drop(leases);
        assert!(lock.try_write().is_some());
    }

    #[test]
    fn raw_rwlock_supports_owned_leases() {
        block_on(async {
            let lock = Arc::new(RawRwLock::new());
            let r1 = lock.read_owned().await;
            let r2 = lock.try_read_owned().expect("second shared reader allowed");
            assert!(lock.try_write_owned().is_none());
            drop(r1);
            drop(r2);
            let w = lock.write_owned().await;
            assert!(lock.try_read_owned().is_none());
            drop(w);
            assert!(lock.try_write_owned().is_some());
        });
    }

    #[test]
    fn notify_count_zero_is_a_noop() {
        let notify = Notify::new();
        let counter = CountingWaker::new();
        let waker = Waker::from(counter.clone());
        let mut wait = pin!(notify.notified());
        assert!(!poll_pinned_with(wait.as_mut(), &waker));

        notify.notify_count(0);
        assert_eq!(notify.permit_count(), 0);
        assert_eq!(counter.count(), 0);
        assert!(!poll_pinned_with(wait.as_mut(), &waker));
    }

    /// Mixed inline `Notified` and detached `NotifyWaiter` parked on the same
    /// `Notify` must both wake on stacked `notify_one` calls and on `notify_all`.
    #[test]
    fn notify_mixed_inline_and_detached_waiters_both_wake() {
        let notify = Notify::new();
        let w1 = CountingWaker::new();
        let w2 = CountingWaker::new();
        let waker1 = Waker::from(w1.clone());
        let waker2 = Waker::from(w2.clone());

        let mut inline = pin!(notify.notified());
        let mut detached = notify.waiter();
        assert!(!poll_pinned_with(inline.as_mut(), &waker1));
        {
            let mut cx2 = Context::from_waker(&waker2);
            assert!(notify.poll_notified(&mut cx2, &mut detached).is_pending());
        }

        notify.notify_one();
        notify.notify_one();
        assert_eq!(w1.count(), 1);
        assert_eq!(w2.count(), 1);
        assert!(poll_pinned_with(inline.as_mut(), &waker1));
        {
            let mut cx2 = Context::from_waker(&waker2);
            assert!(notify.poll_notified(&mut cx2, &mut detached).is_ready());
        }
        assert_eq!(notify.permit_count(), 0);

        // Reuse `detached` across a second cycle with `notify_all`.
        let mut inline2 = pin!(notify.notified());
        assert!(!poll_pinned_with(inline2.as_mut(), &waker1));
        {
            let mut cx2 = Context::from_waker(&waker2);
            assert!(notify.poll_notified(&mut cx2, &mut detached).is_pending());
        }

        notify.notify_all();
        assert_eq!(w1.count(), 2);
        assert_eq!(w2.count(), 2);
        assert!(poll_pinned_with(inline2.as_mut(), &waker1));
        {
            let mut cx2 = Context::from_waker(&waker2);
            assert!(notify.poll_notified(&mut cx2, &mut detached).is_ready());
        }
    }

    /// Dropping a granted writer before polling must hand off ownership to the
    /// next waiter rather than stranding the rwlock.
    #[test]
    fn rwlock_cancel_after_write_grant_hands_off_to_next_waiter() {
        let lock = RawRwLock::new();
        let holder = lock.try_write().expect("initial write lock must succeed");

        let w1 = CountingWaker::new();
        let w2 = CountingWaker::new();
        let waker1 = Waker::from(w1.clone());
        let waker2 = Waker::from(w2.clone());

        let mut second = pin!(lock.write());
        {
            let mut first = pin!(lock.write());
            let mut cx1 = Context::from_waker(&waker1);
            let mut cx2 = Context::from_waker(&waker2);
            assert!(first.as_mut().poll(&mut cx1).is_pending());
            assert!(second.as_mut().poll(&mut cx2).is_pending());

            drop(holder);
            assert_eq!(w1.count(), 1);
            assert_eq!(w2.count(), 0);
            // Dropping `first` after grant passes exclusive ownership to `second`.
        }

        assert_eq!(w2.count(), 1);
        let mut cx2 = Context::from_waker(&waker2);
        let lease = match second.as_mut().poll(&mut cx2) {
            Poll::Ready(lease) => lease,
            Poll::Pending => panic!("second writer must acquire after first cancels"),
        };
        drop(lease);
        assert!(lock.try_write().is_some());
    }

    #[test]
    fn mutex_concurrent_threads_preserve_mutual_exclusion() {
        const THREADS: usize = 4;
        const ITERS: usize = if cfg!(miri) { 10 } else { 128 };

        let mutex = Arc::new(Mutex::new(0usize));
        let threads: Vec<_> = (0..THREADS)
            .map(|_| {
                let mutex = mutex.clone();
                std::thread::spawn(move || {
                    block_on(async {
                        for _ in 0..ITERS {
                            let mut guard = mutex.lock().await;
                            let next = *guard + 1;
                            *guard = next;
                            drop(guard);
                        }
                    });
                })
            })
            .collect();

        for thread in threads {
            thread
                .join()
                .unwrap_or_else(|_| panic!("mutex contention thread panicked"));
        }

        assert_eq!(*block_on(mutex.lock()), THREADS * ITERS);
    }

    #[test]
    fn rwlock_concurrent_readers_and_writers_preserve_invariants() {
        const READERS: usize = 3;
        const WRITERS: usize = 2;
        const ITERS: usize = if cfg!(miri) { 10 } else { 100 };

        let lock = Arc::new(RwLock::new(0usize));
        let mut threads = Vec::with_capacity(READERS + WRITERS);

        for _ in 0..WRITERS {
            let lock = lock.clone();
            threads.push(std::thread::spawn(move || {
                block_on(async {
                    for _ in 0..ITERS {
                        let mut guard = lock.write().await;
                        *guard += 1;
                        drop(guard);
                    }
                });
            }));
        }

        for _ in 0..READERS {
            let lock = lock.clone();
            threads.push(std::thread::spawn(move || {
                block_on(async {
                    let mut last = 0usize;
                    for _ in 0..ITERS {
                        let guard = lock.read().await;
                        assert!(*guard >= last, "rwlock observed value go backwards");
                        last = *guard;
                        drop(guard);
                    }
                });
            }));
        }

        for thread in threads {
            thread
                .join()
                .unwrap_or_else(|_| panic!("rwlock contention thread panicked"));
        }

        assert_eq!(*block_on(lock.read()), WRITERS * ITERS);
    }

    #[test]
    fn progress_signal_concurrent_waiters_and_drops() {
        const ROUNDS: usize = if cfg!(miri) { 6 } else { 32 };
        const WAITERS: usize = 4;

        for _ in 0..ROUNDS {
            let signal = Arc::new(ProgressSignal::new());
            let armed = Arc::new(AtomicUsize::new(0));
            let done = Arc::new(AtomicUsize::new(0));

            let threads: Vec<_> = (0..WAITERS)
                .map(|_| {
                    let signal = signal.clone();
                    let armed = armed.clone();
                    let done = done.clone();
                    std::thread::spawn(move || {
                        block_on(async {
                            let mark = signal.mark();
                            armed.fetch_add(1, Ordering::AcqRel);
                            signal.changed(mark).await;
                        });
                        done.fetch_add(1, Ordering::AcqRel);
                    })
                })
                .collect();

            while armed.load(Ordering::Acquire) != WAITERS {
                std::thread::yield_now();
            }
            signal.signal();

            for thread in threads {
                thread
                    .join()
                    .unwrap_or_else(|_| panic!("progress signal waiter thread panicked"));
            }
            assert_eq!(done.load(Ordering::Acquire), WAITERS);
        }
    }

    struct ReentrantWaker<F: Fn() + Send + Sync + 'static> {
        callback: F,
        wakes: AtomicUsize,
        saw_masked: AtomicBool,
    }

    impl<F: Fn() + Send + Sync + 'static> ReentrantWaker<F> {
        fn new(callback: F) -> Arc<Self> {
            Arc::new(Self {
                callback,
                wakes: AtomicUsize::new(0),
                saw_masked: AtomicBool::new(false),
            })
        }
    }

    impl<F: Fn() + Send + Sync + 'static> Wake for ReentrantWaker<F> {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            if current_thread_mask_depth() != 0 {
                self.saw_masked.store(true, Ordering::Release);
            }
            self.wakes.fetch_add(1, Ordering::AcqRel);
            (self.callback)();
        }
    }

    #[test]
    fn notify_waiter_move_repoll_and_concurrent_drop_under_contention() {
        // Move a parked `NotifyWaiter` by value across a function boundary
        // while `DetachedQueue` holds a pointer into its pinned box, then wake.
        {
            let notify = Notify::new();
            let mut waiter = notify.waiter();
            let w1 = CountingWaker::new();
            let waker1 = Waker::from(w1.clone());
            {
                let mut cx1 = Context::from_waker(&waker1);
                assert!(notify.poll_notified(&mut cx1, &mut waiter).is_pending());
            }
            #[inline(never)]
            fn move_by_value(w: super::NotifyWaiter) -> super::NotifyWaiter {
                w
            }
            let mut waiter = move_by_value(waiter);
            // Re-poll with a distinct waker while still parked.
            let w2 = CountingWaker::new();
            let waker2 = Waker::from(w2.clone());
            {
                let mut cx2 = Context::from_waker(&waker2);
                assert!(notify.poll_notified(&mut cx2, &mut waiter).is_pending());
            }
            notify.notify_one();
            assert_eq!(w1.count(), 0);
            assert_eq!(w2.count(), 1);
            let mut cx2 = Context::from_waker(&waker2);
            assert!(notify.poll_notified(&mut cx2, &mut waiter).is_ready());
        }

        // Multiple `NotifyWaiter`s outliving `Notify` and dropping concurrently.
        {
            let notify = Notify::new();
            let mut waiters: Vec<_> = (0..4)
                .map(|_| {
                    let mut w = notify.waiter();
                    let mut cx = Context::from_waker(Waker::noop());
                    assert!(notify.poll_notified(&mut cx, &mut w).is_pending());
                    w
                })
                .collect();
            drop(notify);
            std::thread::scope(|scope| {
                for w in waiters.drain(..) {
                    scope.spawn(move || drop(w));
                }
            });
        }

        // Concurrent drop of parked inline `Notified` and detached `NotifyWaiter`
        // racing `notify_one` / `notify_all`.
        let rounds = if cfg!(miri) { 8 } else { 32 };
        for round in 0..rounds {
            let notify = Arc::new(Notify::new());
            let parked = Arc::new(AtomicBool::new(false));

            let n_waker = notify.clone();
            let p_waker = parked.clone();
            let t = std::thread::spawn(move || {
                while !p_waker.load(Ordering::Acquire) {
                    std::thread::yield_now();
                }
                if round % 2 == 0 {
                    n_waker.notify_one();
                } else {
                    n_waker.notify_all();
                }
            });

            if round % 4 < 2 {
                {
                    let mut fut = pin!(notify.notified());
                    assert!(!poll_pinned(fut.as_mut()));
                    parked.store(true, Ordering::Release);
                    std::thread::yield_now();
                }
            } else {
                let mut w = notify.waiter();
                let mut cx = Context::from_waker(Waker::noop());
                assert!(notify.poll_notified(&mut cx, &mut w).is_pending());
                parked.store(true, Ordering::Release);
                std::thread::yield_now();
                drop(w);
            }

            t.join().expect("waker thread panicked");
        }
    }

    #[test]
    fn notify_reentrant_waker_calls_notify_and_drops_sibling_safely() {
        let notify = Arc::new(Notify::new());
        let sibling_slot: Arc<std::sync::Mutex<Option<super::NotifyWaiter>>> =
            Arc::new(std::sync::Mutex::new(None));

        let mut sibling = notify.waiter();
        {
            let mut cx = Context::from_waker(Waker::noop());
            assert!(notify.poll_notified(&mut cx, &mut sibling).is_pending());
        }
        *sibling_slot.lock().expect("lock sibling") = Some(sibling);

        let notify_cb = notify.clone();
        let sibling_cb = sibling_slot.clone();
        let reentrant = ReentrantWaker::new(move || {
            // Re-enter both `notify_one` and sibling `Drop` synchronously from `wake()`.
            drop(sibling_cb.lock().expect("lock sibling").take());
            notify_cb.notify_one();
        });
        let waker = Waker::from(reentrant.clone());

        let mut first = pin!(notify.notified());
        assert!(!poll_pinned_with(first.as_mut(), &waker));

        // Second inline waiter should receive the re-entrant `notify_one()` permit.
        let second_counter = CountingWaker::new();
        let second_waker = Waker::from(second_counter.clone());
        let mut second = pin!(notify.notified());
        assert!(!poll_pinned_with(second.as_mut(), &second_waker));

        notify.notify_one();
        assert_eq!(reentrant.wakes.load(Ordering::Acquire), 1);
        assert!(
            !reentrant.saw_masked.load(Ordering::Acquire),
            "re-entrant wake must run with local interrupts unmasked"
        );
        assert_eq!(second_counter.count(), 1);
        assert!(poll_pinned_with(first.as_mut(), &waker));
        assert!(poll_pinned_with(second.as_mut(), &second_waker));
    }

    #[test]
    fn progress_signal_concurrent_cancel_and_reentrant_waker() {
        // Re-entrant `Waker` invoking `signal()` synchronously inside `wake()`.
        let signal = Arc::new(ProgressSignal::new());
        let reentered = Arc::new(AtomicBool::new(false));
        let signal_cb = signal.clone();
        let reentered_cb = reentered.clone();
        let reentrant = ReentrantWaker::new(move || {
            if !reentered_cb.swap(true, Ordering::AcqRel) {
                signal_cb.signal();
            }
        });
        let waker = Waker::from(reentrant.clone());
        let mark = signal.mark();
        let mut fut = pin!(signal.changed(mark));
        assert!(!poll_pinned_with(fut.as_mut(), &waker));
        signal.signal();
        assert_eq!(reentrant.wakes.load(Ordering::Acquire), 1);
        assert!(!reentrant.saw_masked.load(Ordering::Acquire));
        assert!(poll_pinned_with(fut.as_mut(), &waker));

        // Concurrent cancel racing `signal()`.
        let rounds = if cfg!(miri) { 8 } else { 32 };
        for _ in 0..rounds {
            let signal = Arc::new(ProgressSignal::new());
            let parked = Arc::new(AtomicBool::new(false));
            let s2 = signal.clone();
            let p2 = parked.clone();
            let t = std::thread::spawn(move || {
                while !p2.load(Ordering::Acquire) {
                    std::thread::yield_now();
                }
                s2.signal();
            });
            {
                let mark = signal.mark();
                let mut fut = pin!(signal.changed(mark));
                assert!(!poll_pinned(fut.as_mut()));
                parked.store(true, Ordering::Release);
                std::thread::yield_now();
            }
            t.join().expect("signal thread panicked");
        }
    }

    type BoxedTask = Pin<Box<dyn Future<Output = ()> + Send>>;

    #[test]
    fn mutex_concurrent_cancel_and_reentrant_waker() {
        // Re-entrant `Waker` synchronously polling and dropping the granted
        // lock future inside `wake()` to chain-wake the next waiter.
        let mutex = Arc::new(RawMutex::new());
        let holder = mutex.try_lock().expect("initial lock");
        let first_fut: Arc<std::sync::Mutex<Option<BoxedTask>>> =
            Arc::new(std::sync::Mutex::new(None));
        let mutex_for_first = mutex.clone();
        let mut boxed_first: BoxedTask = Box::pin(async move {
            let _lease = mutex_for_first.lock_owned().await;
        });
        let first_slot_cb = first_fut.clone();
        let reentrant = ReentrantWaker::new(move || {
            if let Some(mut fut) = first_slot_cb.lock().expect("lock first").take() {
                let mut cx = Context::from_waker(Waker::noop());
                assert!(
                    fut.as_mut().poll(&mut cx).is_ready(),
                    "granted mutex future must complete on re-entrant poll"
                );
            }
        });
        let first_waker = Waker::from(reentrant.clone());
        {
            let mut cx = Context::from_waker(&first_waker);
            assert!(boxed_first.as_mut().poll(&mut cx).is_pending());
        }
        *first_fut.lock().expect("store first") = Some(boxed_first);

        let second_counter = CountingWaker::new();
        let second_waker = Waker::from(second_counter.clone());
        let mut second = pin!(mutex.lock());
        {
            let mut cx = Context::from_waker(&second_waker);
            assert!(second.as_mut().poll(&mut cx).is_pending());
        }

        // Releasing `holder` grants `first`; its re-entrant waker polls and
        // immediately drops `first`'s lease, chaining directly to `second`.
        drop(holder);
        assert_eq!(reentrant.wakes.load(Ordering::Acquire), 1);
        assert_eq!(second_counter.count(), 1);
        {
            let mut cx = Context::from_waker(&second_waker);
            let lease = match second.as_mut().poll(&mut cx) {
                Poll::Ready(lease) => lease,
                Poll::Pending => panic!("second waiter must inherit lock from re-entrant first"),
            };
            drop(lease);
        }
        assert!(mutex.try_lock().is_some());

        // Concurrent cancel racing unlock.
        let rounds = if cfg!(miri) { 8 } else { 32 };
        for _ in 0..rounds {
            let mutex = Arc::new(RawMutex::new());
            let lease = mutex.try_lock().expect("initial lock");
            let parked = Arc::new(AtomicBool::new(false));
            let m2 = mutex.clone();
            let p2 = parked.clone();
            let t = std::thread::spawn(move || {
                let mut cx = Context::from_waker(Waker::noop());
                let mut fut = pin!(m2.lock());
                assert!(fut.as_mut().poll(&mut cx).is_pending());
                p2.store(true, Ordering::Release);
                std::thread::yield_now();
            });
            while !parked.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            drop(lease);
            t.join().expect("mutex cancel thread panicked");
            assert!(mutex.try_lock().is_some());
        }
    }

    #[test]
    fn rwlock_concurrent_cancel_and_reentrant_batch_waker() {
        // Queue more readers than `WAKE_BATCH` (20 > 16) followed by a writer.
        // Each reader's waker synchronously polls and drops its read lease
        // inside `wake()`, exercising re-entrant `unlock_read_raw` while the
        // outer `dispatch_waiters` is mid-batch loop.
        let rw = Arc::new(RawRwLock::new());
        let writer_holder = rw.try_write().expect("initial write");
        let completed_readers = Arc::new(AtomicUsize::new(0));
        let reader_count = crate::wait_list::WAKE_BATCH + 4;

        for _ in 0..reader_count {
            let slot: Arc<std::sync::Mutex<Option<BoxedTask>>> =
                Arc::new(std::sync::Mutex::new(None));
            let rw_reader = rw.clone();
            let mut fut: BoxedTask = Box::pin(async move {
                let _lease = rw_reader.read_owned().await;
            });
            let slot_cb = slot.clone();
            let done_cb = completed_readers.clone();
            let waker = Waker::from(ReentrantWaker::new(move || {
                if let Some(mut f) = slot_cb.lock().expect("lock reader").take() {
                    let mut cx = Context::from_waker(Waker::noop());
                    assert!(f.as_mut().poll(&mut cx).is_ready());
                    done_cb.fetch_add(1, Ordering::AcqRel);
                }
            }));
            let mut cx = Context::from_waker(&waker);
            assert!(fut.as_mut().poll(&mut cx).is_pending());
            *slot.lock().expect("store reader") = Some(fut);
        }

        let writer_counter = CountingWaker::new();
        let writer_waker = Waker::from(writer_counter.clone());
        let mut trailing_writer = pin!(rw.write());
        {
            let mut cx = Context::from_waker(&writer_waker);
            assert!(trailing_writer.as_mut().poll(&mut cx).is_pending());
        }

        drop(writer_holder);
        assert_eq!(completed_readers.load(Ordering::Acquire), reader_count);
        assert_eq!(writer_counter.count(), 1);
        {
            let mut cx = Context::from_waker(&writer_waker);
            let lease = match trailing_writer.as_mut().poll(&mut cx) {
                Poll::Ready(lease) => lease,
                Poll::Pending => panic!("trailing writer must be granted after re-entrant readers"),
            };
            drop(lease);
        }
        assert!(rw.try_write().is_some());

        // Concurrent reader and writer cancels racing writer unlock.
        let rounds = if cfg!(miri) { 8 } else { 32 };
        for round in 0..rounds {
            let rw = Arc::new(RawRwLock::new());
            let w_lease = rw.try_write().expect("initial write");
            let parked = Arc::new(AtomicBool::new(false));
            let rw2 = rw.clone();
            let p2 = parked.clone();
            let t = std::thread::spawn(move || {
                let mut cx = Context::from_waker(Waker::noop());
                if round % 2 == 0 {
                    let mut fut = pin!(rw2.read());
                    assert!(fut.as_mut().poll(&mut cx).is_pending());
                    p2.store(true, Ordering::Release);
                    std::thread::yield_now();
                } else {
                    let mut fut = pin!(rw2.write());
                    assert!(fut.as_mut().poll(&mut cx).is_pending());
                    p2.store(true, Ordering::Release);
                    std::thread::yield_now();
                }
            });
            while !parked.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            drop(w_lease);
            t.join().expect("rwlock cancel thread panicked");
            assert!(rw.try_write().is_some());
        }
    }

    #[cfg(all(target_pointer_width = "64", not(loom)))]
    #[test]
    fn wait_node_and_future_sizes_fit_compact_footprints() {
        use core::mem::{size_of, size_of_val};

        use super::{
            Notified, ProgressChanged, RawMutexLockFuture, RawRwLockReadFuture,
            RawRwLockWriteFuture,
        };
        use crate::wait_list::WaitNode;

        // `()` and `u8` tags pack into `AtomicU8`'s trailing alignment padding.
        assert_eq!(size_of::<WaitNode<()>>(), 40);
        assert_eq!(size_of::<WaitNode<u8>>(), 40);
        assert_eq!(size_of::<WaitNode<u64>>(), 48);

        assert_eq!(size_of::<RawMutexLockFuture<'_>>(), 48);
        assert_eq!(size_of::<RawRwLockReadFuture<'_>>(), 48);
        assert_eq!(size_of::<RawRwLockWriteFuture<'_>>(), 48);
        assert_eq!(size_of::<Notified<'_>>(), 64);
        assert_eq!(size_of::<ProgressChanged<'_>>(), 64);

        let mutex = RawMutex::new();
        let rw = RawRwLock::new();
        assert_eq!(size_of_val(&mutex.lock()), 48);
        assert_eq!(size_of_val(&rw.read()), 48);
        assert_eq!(size_of_val(&rw.write()), 48);
    }
}
