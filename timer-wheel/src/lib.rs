#![no_std]
#![deny(
    unsafe_op_in_unsafe_fn,
    clippy::undocumented_unsafe_blocks,
    clippy::multiple_unsafe_ops_per_block,
    clippy::missing_safety_doc,
    clippy::borrow_as_ptr,
    clippy::ptr_as_ptr,
    clippy::cast_ptr_alignment,
    clippy::transmute_ptr_to_ptr
)]
//! Hierarchical timing wheel with intrusive, zero-allocation pinned sleep nodes
//! and a completely safe public API.
//!
//! This is Tokio's hierarchical wheel (`runtime/time/wheel`, 1.54):
//! [`TIMER_WHEEL_LEVELS`] levels of [`TIMER_WHEEL_SLOTS`] slots, each slot an
//! intrusive doubly linked list of [`SleepNode`]s, with one occupancy word per
//! level so the next expiration is found by `rotate_right` and `trailing_zeros`
//! rather than by a scan. A slot is processed whole: every node in it is either
//! due, and moves to the `pending` list, or is re-filed one level down. Each
//! node is re-filed at most `TIMER_WHEEL_LEVELS - 1` times in its life, except
//! a deadline past the top level's horizon, which the top level carries round
//! once per rotation.
//!
//! The wheel allocates nothing and owns no node. A [`SleepNode`] is embedded
//! in place inside a pinned future or slot, and the wheel links that memory in
//! place, so registering cannot fail for capacity: there is nothing to run out
//! of. `pending` is wheel-owned, so a node that is due but not yet fired can
//! still be unlinked by its node's drop or explicit cancellation.
//!
//! # Concurrency contract
//!
//! - Each [`TimingWheel`] owns its per-wheel spin lock. No operation inside the
//!   lock allocates, invokes a [`Waker`], or drops a [`Waker`];
//!   [`WheelGuard::fire_next`] returns the popped waker so the caller wakes it
//!   after releasing the lock.
//! - Each [`SleepNode`] is `!Unpin` and invariant in its wheel-domain lifetime
//!   `'w`. Dropping a [`SleepNode`] unlinks it from its current home wheel
//!   before its memory can be reused, using a lock-free `Acquire` fast path
//!   when already [`NodeState::Idle`] or [`NodeState::Done`] and the
//!   `lock_hrtimer_base` home-following retry loop otherwise.
//! - Cross-wheel hand-over ([`WheelGuard::move_to`] for `'static` wheels and
//!   [`WheelGroup::move_to`] for scoped wheel groups) moves nodes while holding
//!   both wheel locks and updates each node's home before releasing either
//!   lock, so concurrent cancellers follow the moved node to its new home.
//!
//! # Lifetime safety
//!
//! A [`SleepNode`] cannot outlive the [`TimingWheel`] it is registered on:
//!
//! ```compile_fail
//! use core::pin::pin;
//! use helios_timer_wheel::{SleepNode, TimingWheel};
//!
//! let node = pin!(SleepNode::new());
//! {
//!     let wheel = TimingWheel::new(0);
//!     wheel.lock().register(node.as_ref(), 10);
//! }
//! ```

#[cfg(any(test, loom))]
extern crate alloc;
#[cfg(any(test, loom))]
extern crate std;

mod sync_prim;

use core::marker::{PhantomData, PhantomPinned};
use core::pin::Pin;
use core::ptr::{self, NonNull};
use core::task::Waker;

use sync_prim::{AtomicPtr, AtomicU8, AtomicWaker, Cell, Ordering, SpinMutex, SpinMutexGuard};

/// Bits of a tick each level resolves: 64 slots, so one `u64` holds a
/// level's occupancy (Tokio `wheel/mod.rs`, `BITS_PER_LEVEL`).
const LEVEL_BITS: u32 = 6;

/// Slots per level (Tokio `wheel/level.rs`, `LEVEL_MULT`).
pub const TIMER_WHEEL_SLOTS: usize = 1 << LEVEL_BITS;

/// Levels in the wheel (Tokio `wheel/mod.rs`, `NUM_LEVELS`): 64⁶ quanta
/// (about 39.8 days at a 50 µs quantum) before a deadline is carried round
/// the top level.
pub const TIMER_WHEEL_LEVELS: usize = 6;

// One occupancy word per level.
const _: () = assert!(TIMER_WHEEL_SLOTS == u64::BITS as usize);

/// Ticks the wheel spans before a deadline is filed in the top level and
/// carried round it (Tokio `wheel/mod.rs`, `MAX_DURATION`).
const MAX_DURATION: u64 = 1 << (LEVEL_BITS as usize * TIMER_WHEEL_LEVELS);

const STATE_IDLE: u8 = NodeState::Idle as u8;
const STATE_REGISTERED: u8 = NodeState::Registered as u8;
const STATE_FIRING: u8 = NodeState::Firing as u8;
const STATE_DONE: u8 = NodeState::Done as u8;
/// Internal transient state held briefly by a winning `register` call while it
/// writes `deadline_tick`, links the node, and publishes `home` under the wheel
/// lock. Prevents concurrent `register` calls on a shared `&SleepNode` from
/// racing on the node's cells.
const STATE_REGISTERING: u8 = 4;

/// Where a sleep node is in its lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NodeState {
    /// On no list, and no wheel holds its address.
    Idle = 0,
    /// Linked in a slot list or in `pending`. Entered only under the lock.
    Registered = 1,
    /// Off the wheel; its firer, still holding the lock, is taking its
    /// waker. Exists only while that lock is held.
    Firing = 2,
    /// Off the wheel for good: fired, or deregistered. Stored only under
    /// the lock, as the last access of whoever took it off.
    Done = 3,
}

impl NodeState {
    fn from_raw(value: u8) -> Self {
        match value {
            STATE_IDLE | STATE_REGISTERING => Self::Idle,
            STATE_REGISTERED => Self::Registered,
            STATE_FIRING => Self::Firing,
            STATE_DONE => Self::Done,
            _ => panic!("sleep node state {value} was never stored"),
        }
    }

    /// Whether a poll that reads this state completes the sleep.
    #[inline]
    pub const fn is_complete(self) -> bool {
        matches!(self, Self::Firing | Self::Done)
    }
}

#[derive(Clone, Copy)]
struct Links {
    prev: Option<NonNull<NodeInner>>,
    next: Option<NonNull<NodeInner>>,
}

impl Links {
    const UNLINKED: Self = Self {
        prev: None,
        next: None,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    Slot { level: u8, slot: u8 },
    Pending,
}

/// Lifetime-erased interior of [`SleepNode`] stored in wheel lists.
///
/// `links`, `deadline_tick` and `place` are touched only under the lock of
/// the node's home (the lock invariant). `home` is written only with that
/// lock held, and by a hand-over with the new home's lock held as well,
/// and read anywhere; `state` is transitioned from `Idle` to `Registering`
/// via CAS and otherwise written only under the home lock; `waker` is
/// registered by the poller and taken by the firer.
struct NodeInner {
    links: Cell<Links>,
    deadline_tick: Cell<u64>,
    place: Cell<Option<Place>>,
    home: AtomicPtr<TimingWheel>,
    state: AtomicU8,
    waker: AtomicWaker,
    _pin: PhantomPinned,
}

// SAFETY: the cells are touched only by the holder of the home lock (or the
// single thread that won `Idle -> Registering` under that lock), which the
// mutex hands to one thread at a time and whose acquire orders each holder
// after the last. `home` and `state` are atomics and `AtomicWaker` is
// `Send + Sync`.
unsafe impl Send for NodeInner {}
// SAFETY: as for `Send`: a shared node is read and written only through
// atomics, `AtomicWaker`, or the cells under the home lock.
unsafe impl Sync for NodeInner {}

impl NodeInner {
    #[cfg(not(loom))]
    const fn new() -> Self {
        Self {
            links: Cell::new(Links::UNLINKED),
            deadline_tick: Cell::new(0),
            place: Cell::new(None),
            home: AtomicPtr::new(ptr::null_mut()),
            state: AtomicU8::new(STATE_IDLE),
            waker: AtomicWaker::new(),
            _pin: PhantomPinned,
        }
    }

    #[cfg(loom)]
    fn new() -> Self {
        Self {
            links: Cell::new(Links::UNLINKED),
            deadline_tick: Cell::new(0),
            place: Cell::new(None),
            home: AtomicPtr::new(ptr::null_mut()),
            state: AtomicU8::new(STATE_IDLE),
            waker: AtomicWaker::new(),
            _pin: PhantomPinned,
        }
    }

    /// Returns the raw home pointer using `Acquire` ordering.
    #[inline]
    fn home_raw(&self) -> *const TimingWheel {
        self.home.load(Ordering::Acquire).cast_const()
    }

    /// Fires a node the wheel has just taken off `pending` and returns its
    /// waker, to be woken once the lock is released.
    ///
    /// `Firing` is stored before the waker is taken, as `AtomicWaker` requires
    /// of every waker: a poll that registers a new waker concurrently either
    /// has it taken here, or sees the `WAKING` bit this take sets, which orders
    /// it after the `Firing` store, so its re-test reads a complete state.
    /// `Done` is stored last, and nothing touches the node after it.
    ///
    /// # Safety
    ///
    /// The caller holds the wheel lock and has unlinked `node`, which was
    /// [`NodeState::Registered`] and therefore remains live until the terminal
    /// `Done` store completes.
    unsafe fn fire(node: NonNull<Self>) -> Option<Waker> {
        // SAFETY: `node` is live until the terminal `Release` store to `state`.
        let state = unsafe { node_state(node) };
        debug_assert_eq!(state.load(Ordering::Acquire), STATE_REGISTERED);
        state.store(STATE_FIRING, Ordering::Release);
        // SAFETY: `node` is still live; any concurrent dropper that reads
        // `Firing` waits on the wheel lock this caller holds.
        let waker = unsafe { node_waker(node) }.take();
        // Terminal `Release` store: once a dropper's `Acquire` load observes
        // `Done`, the node may be freed immediately. Nothing touches `node`
        // after this store.
        state.store(STATE_DONE, Ordering::Release);
        waker
    }
}

/// Projects `&AtomicU8` for `node.state` without creating `&NodeInner`.
///
/// # Safety
///
/// `node` must be live and properly aligned.
#[inline]
unsafe fn node_state<'a>(node: NonNull<NodeInner>) -> &'a AtomicU8 {
    let raw = node.as_ptr();
    // SAFETY: caller guarantees `node` is live and properly aligned.
    let ptr = unsafe { &raw const (*raw).state };
    // SAFETY: `ptr` points to the live `AtomicU8` field of `node`.
    unsafe { &*ptr }
}

/// Projects `&AtomicPtr<TimingWheel>` for `node.home` without creating `&NodeInner`.
///
/// # Safety
///
/// `node` must be live and properly aligned.
#[inline]
unsafe fn node_home<'a>(node: NonNull<NodeInner>) -> &'a AtomicPtr<TimingWheel> {
    let raw = node.as_ptr();
    // SAFETY: caller guarantees `node` is live and properly aligned.
    let ptr = unsafe { &raw const (*raw).home };
    // SAFETY: `ptr` points to the live `AtomicPtr` field of `node`.
    unsafe { &*ptr }
}

/// Projects `&AtomicWaker` for `node.waker` without creating `&NodeInner`.
///
/// # Safety
///
/// `node` must be live and properly aligned.
#[inline]
unsafe fn node_waker<'a>(node: NonNull<NodeInner>) -> &'a AtomicWaker {
    let raw = node.as_ptr();
    // SAFETY: caller guarantees `node` is live and properly aligned.
    let ptr = unsafe { &raw const (*raw).waker };
    // SAFETY: `ptr` points to the live `AtomicWaker` field of `node`.
    unsafe { &*ptr }
}

/// Runs `f` with exclusive access to `node.links`.
///
/// # Safety
///
/// `node` must be live and properly aligned, and the caller must hold the lock
/// of `node`'s home wheel.
#[inline]
unsafe fn with_node_links<R>(node: NonNull<NodeInner>, f: impl FnOnce(&mut Links) -> R) -> R {
    let raw = node.as_ptr();
    // SAFETY: caller guarantees `node` is live and properly aligned.
    let cell = unsafe { &raw const (*raw).links };
    // SAFETY: caller holds the owning wheel lock, granting exclusive access.
    unsafe { Cell::with_mut_raw(cell, f) }
}

/// Runs `f` with exclusive access to `node.deadline_tick`.
///
/// # Safety
///
/// `node` must be live and properly aligned, and the caller must hold the lock
/// of `node`'s home wheel.
#[inline]
unsafe fn with_node_deadline_tick<R>(node: NonNull<NodeInner>, f: impl FnOnce(&mut u64) -> R) -> R {
    let raw = node.as_ptr();
    // SAFETY: caller guarantees `node` is live and properly aligned.
    let cell = unsafe { &raw const (*raw).deadline_tick };
    // SAFETY: caller holds the owning wheel lock, granting exclusive access.
    unsafe { Cell::with_mut_raw(cell, f) }
}

/// Runs `f` with exclusive access to `node.place`.
///
/// # Safety
///
/// `node` must be live and properly aligned, and the caller must hold the lock
/// of `node`'s home wheel.
#[inline]
unsafe fn with_node_place<R>(
    node: NonNull<NodeInner>,
    f: impl FnOnce(&mut Option<Place>) -> R,
) -> R {
    let raw = node.as_ptr();
    // SAFETY: caller guarantees `node` is live and properly aligned.
    let cell = unsafe { &raw const (*raw).place };
    // SAFETY: caller holds the owning wheel lock, granting exclusive access.
    unsafe { Cell::with_mut_raw(cell, f) }
}

/// A sleep's intrusive wheel node, embedded in place inside a pinned future or
/// slot.
///
/// The lifetime `'w` defaults to `'static` for long-lived kernel timer bases
/// and is invariant so the borrow checker guarantees every [`TimingWheel`]
/// that can ever hold this node outlives it. Dropping a `SleepNode`
/// automatically unlinks it from whichever wheel currently holds it before its
/// memory can be reused.
pub struct SleepNode<'w> {
    inner: NodeInner,
    _wheel: PhantomData<fn(&'w TimingWheel) -> &'w TimingWheel>,
}

impl<'w> SleepNode<'w> {
    /// Creates an unregistered [`SleepNode`] in [`NodeState::Idle`].
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            inner: NodeInner::new(),
            _wheel: PhantomData,
        }
    }

    /// Creates an unregistered [`SleepNode`] in [`NodeState::Idle`].
    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            inner: NodeInner::new(),
            _wheel: PhantomData,
        }
    }

    /// The node's current state.
    ///
    /// Uses `Acquire` ordering: reading [`NodeState::Done`] synchronizes with
    /// the `Release` store its remover made as its last access.
    #[inline]
    pub fn state(&self) -> NodeState {
        NodeState::from_raw(self.inner.state.load(Ordering::Acquire))
    }

    /// Whether the node has fired or completed ([`NodeState::Firing`] or
    /// [`NodeState::Done`]).
    #[inline]
    pub fn is_complete(&self) -> bool {
        self.state().is_complete()
    }

    /// Registers the waker that firing this node will wake.
    ///
    /// Lock-free; the poller calls this before re-testing [`Self::state`] or
    /// [`Self::is_complete`] per `AtomicWaker`'s protocol.
    #[inline]
    pub fn register_waker(&self, waker: &Waker) {
        self.inner.waker.register(waker);
    }

    /// Takes the node off whichever wheel it is on, unless a firer already has,
    /// and leaves it [`NodeState::Done`] (Linux `lock_hrtimer_base`).
    ///
    /// If the node is [`NodeState::Idle`] or already [`NodeState::Done`],
    /// returns immediately without taking any lock.
    pub fn deregister(&self) {
        loop {
            match self.inner.state.load(Ordering::Acquire) {
                STATE_IDLE | STATE_DONE => return,
                STATE_REGISTERING => {
                    sync_prim::spin_loop();
                }
                STATE_REGISTERED | STATE_FIRING => {
                    let home_ptr = self.inner.home_raw();
                    assert!(
                        !home_ptr.is_null(),
                        "a registered sleep node must have a non-null home wheel"
                    );
                    // SAFETY: `self` is bound to `'w`, so every wheel that can
                    // ever be stored in `self.inner.home` outlives `self`.
                    let home = unsafe { &*home_ptr };
                    let mut wheel = home.inner.lock();
                    if ptr::eq(self.inner.home_raw(), home_ptr) {
                        // SAFETY: `self` is live (we hold `&self`), `wheel` is
                        // the lock of its confirmed current home, and every
                        // node linked in `wheel` is live.
                        unsafe { wheel.deregister(self.inner_ptr()) };
                        return;
                    }
                }
                other => panic!("sleep node state {other} was never stored"),
            }
        }
    }

    /// Returns a non-null pointer to `self.inner` preserving interior-mutability
    /// provenance over every `Cell`, atomic, and `AtomicWaker` field.
    #[inline]
    fn inner_ptr(&self) -> NonNull<NodeInner> {
        let raw = (&raw const self.inner).cast_mut();
        // SAFETY: `self.inner` is a valid field of `self`, so its address is non-null.
        unsafe { NonNull::new_unchecked(raw) }
    }
}

impl Default for SleepNode<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for SleepNode<'_> {
    fn drop(&mut self) {
        // Deregister through `&self` without creating `&mut` references to
        // fields while a concurrent firer or hand-over may still hold a pointer
        // to `self.inner`. Because `SleepNode` is `!Unpin`, entering `drop`
        // does not assert aliasing exclusion before `deregister` synchronizes
        // with the terminal `Done` store.
        self.deregister();
    }
}

/// An intrusive doubly linked list of nodes through their [`Links`].
struct List {
    head: Option<NonNull<NodeInner>>,
    tail: Option<NonNull<NodeInner>>,
}

impl List {
    const fn new() -> Self {
        Self {
            head: None,
            tail: None,
        }
    }

    fn is_empty(&self) -> bool {
        self.head.is_none()
    }

    /// # Safety
    ///
    /// The caller holds the wheel lock, `node` is live and on no list, and
    /// every node on this list is live.
    unsafe fn push_front(&mut self, node: NonNull<NodeInner>) {
        let old_head = self.head;
        // SAFETY: `node` is live, on no list, and the lock is held.
        unsafe {
            with_node_links(node, |links| {
                debug_assert!(links.prev.is_none() && links.next.is_none());
                *links = Links {
                    prev: None,
                    next: old_head,
                };
            });
        }
        match old_head {
            Some(head) => {
                // SAFETY: `head` is on this list and live, and the lock is held.
                unsafe {
                    with_node_links(head, |head_links| {
                        debug_assert!(head_links.prev.is_none());
                        head_links.prev = Some(node);
                    });
                }
            }
            None => self.tail = Some(node),
        }
        self.head = Some(node);
    }

    /// # Safety
    ///
    /// The caller holds the wheel lock, `node` is on this list, and every
    /// node on it is live.
    unsafe fn remove(&mut self, node: NonNull<NodeInner>) {
        // SAFETY: `node` is on this list and live, and the lock is held.
        let Links { prev, next } = unsafe {
            with_node_links(node, |links| {
                let saved = *links;
                *links = Links::UNLINKED;
                saved
            })
        };
        match prev {
            Some(prev_node) => {
                // SAFETY: `prev_node` is on this list and live, and the lock is held.
                unsafe {
                    with_node_links(prev_node, |prev_links| {
                        debug_assert_eq!(prev_links.next, Some(node));
                        prev_links.next = next;
                    });
                }
            }
            None => {
                debug_assert_eq!(self.head, Some(node));
                self.head = next;
            }
        }
        match next {
            Some(next_node) => {
                // SAFETY: `next_node` is on this list and live, and the lock is held.
                unsafe {
                    with_node_links(next_node, |next_links| {
                        debug_assert_eq!(next_links.prev, Some(node));
                        next_links.prev = prev;
                    });
                }
            }
            None => {
                debug_assert_eq!(self.tail, Some(node));
                self.tail = prev;
            }
        }
    }

    /// The oldest node pushed, unlinked.
    ///
    /// # Safety
    ///
    /// The caller holds the wheel lock and every node on this list is live.
    unsafe fn pop_back(&mut self) -> Option<NonNull<NodeInner>> {
        let tail = self.tail?;
        // SAFETY: `tail` is on this list; the rest is the caller's contract.
        unsafe { self.remove(tail) };
        Some(tail)
    }

    /// # Safety
    ///
    /// The caller holds the wheel lock and every node on this list is live.
    unsafe fn len(&self) -> usize {
        let mut count = 0;
        let mut node = self.head;
        while let Some(current) = node {
            count += 1;
            // SAFETY: `current` is on this list and live, and the lock is held.
            node = unsafe { with_node_links(current, |links| links.next) };
        }
        count
    }

    /// Walks the list verifying doubly-linked invariants in tests.
    ///
    /// # Safety
    ///
    /// The caller holds the wheel lock and every node on this list is live.
    #[cfg(all(test, not(loom)))]
    unsafe fn assert_invariants(&self, expected_place: Place, expected_home: *const TimingWheel) {
        if self.head.is_none() {
            assert!(self.tail.is_none(), "empty list has non-null tail");
            return;
        }
        assert!(self.tail.is_some(), "non-empty list has null tail");
        let mut prev = None;
        let mut cur = self.head;
        while let Some(node) = cur {
            // SAFETY: every node on this list is live and the lock is held.
            let state = unsafe { node_state(node) }.load(Ordering::Acquire);
            assert_eq!(state, STATE_REGISTERED, "linked node is not Registered");
            // SAFETY: every node on this list is live and the lock is held.
            let home = unsafe { node_home(node) }
                .load(Ordering::Acquire)
                .cast_const();
            assert!(ptr::eq(home, expected_home), "linked node names wrong home");
            // SAFETY: every node on this list is live and the lock is held.
            let place = unsafe { with_node_place(node, |place| *place) };
            assert_eq!(
                place,
                Some(expected_place),
                "linked node records wrong place"
            );
            // SAFETY: every node on this list is live and the lock is held.
            let links = unsafe { with_node_links(node, |links| *links) };
            assert_eq!(links.prev, prev, "broken doubly-linked back-pointer");
            prev = Some(node);
            cur = links.next;
        }
        assert_eq!(prev, self.tail, "list tail does not match last node");
    }
}

/// What one batch of a hand-over ([`WheelGuard::move_to`] or
/// [`WheelGroup::move_to`]) moved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MovedNodes {
    /// The earliest tick among the nodes moved, if any were.
    pub earliest_tick: Option<u64>,
    /// Whether the wheel moved from is now empty.
    pub emptied: bool,
}

/// When a level's next occupied slot must be processed.
struct Expiration {
    level: usize,
    slot: usize,
    /// The quantum tick at which the slot is processed: its start.
    deadline: u64,
}

/// The wheel storage guarded by [`TimingWheel`]'s mutex.
///
/// `#[repr(C)]` keeps the words every lock holder touches (`elapsed`,
/// `pending`, the occupancy words) together at the front, on the lock's own
/// cache lines; the slot heads follow.
#[repr(C)]
struct WheelInner {
    /// The quantum tick the wheel has been advanced to.
    elapsed: u64,
    /// Due nodes not yet fired, newest at the front.
    pending: List,
    /// Bit `s` of word `l` is set while slot `s` of level `l` is non-empty.
    occupied: [u64; TIMER_WHEEL_LEVELS],
    #[cfg(not(loom))]
    slots: [[List; TIMER_WHEEL_SLOTS]; TIMER_WHEEL_LEVELS],
    /// Heap-backed under `--cfg loom` because Loom's generator coroutines use
    /// tiny default stacks smaller than an inline 6 KiB slot table.
    #[cfg(loom)]
    slots: alloc::vec::Vec<alloc::vec::Vec<List>>,
}

// SAFETY: the wheel owns no node. The pointers it holds are dereferenced only
// while the wheel's mutex is held, and every linked node's `Drop` unlinks it
// under its home lock before its memory is released.
unsafe impl Send for WheelInner {}

impl WheelInner {
    #[cfg(not(loom))]
    const fn new(elapsed: u64) -> Self {
        Self {
            elapsed,
            pending: List::new(),
            occupied: [0; TIMER_WHEEL_LEVELS],
            slots: [const { [const { List::new() }; TIMER_WHEEL_SLOTS] }; TIMER_WHEEL_LEVELS],
        }
    }

    #[cfg(loom)]
    fn new(elapsed: u64) -> Self {
        let mut slots = alloc::vec::Vec::with_capacity(TIMER_WHEEL_LEVELS);
        for _ in 0..TIMER_WHEEL_LEVELS {
            let mut level = alloc::vec::Vec::with_capacity(TIMER_WHEEL_SLOTS);
            for _ in 0..TIMER_WHEEL_SLOTS {
                level.push(List::new());
            }
            slots.push(level);
        }
        Self {
            elapsed,
            pending: List::new(),
            occupied: [0; TIMER_WHEEL_LEVELS],
            slots,
        }
    }

    fn is_empty(&self) -> bool {
        self.pending.is_empty() && self.occupied.iter().all(|&word| word == 0)
    }

    fn restart(&mut self, elapsed: u64) {
        assert!(
            self.is_empty(),
            "a timer wheel comes online with sleeps still registered on it"
        );
        self.elapsed = elapsed;
    }

    /// Links `node` under `deadline_tick`, sets `home` as its home, and marks
    /// it [`NodeState::Registered`].
    ///
    /// # Safety
    ///
    /// `home` is the [`TimingWheel`] whose lock guards `&mut self`, `home`
    /// outlives `node`, `node` is pinned, and its `Drop` will unlink it before
    /// its memory is reused.
    unsafe fn register(
        &mut self,
        home: *const TimingWheel,
        node: NonNull<NodeInner>,
        deadline_tick: u64,
    ) {
        // SAFETY: `node` is pinned and live (caller holds `Pin<&SleepNode>`).
        let state = unsafe { node_state(node) };
        match state.compare_exchange(
            STATE_IDLE,
            STATE_REGISTERING,
            Ordering::Acquire,
            Ordering::Acquire,
        ) {
            Ok(_) => {}
            Err(actual) => {
                panic!(
                    "cannot register sleep node in state {:?} (raw {actual})",
                    NodeState::from_raw(actual)
                );
            }
        }
        // SAFETY: winning `Idle -> Registering` while holding `home`'s lock
        // grants exclusive access to `node`'s cells.
        unsafe {
            with_node_deadline_tick(node, |tick| *tick = deadline_tick);
        }
        // SAFETY: the lock is held and `node` is live and on no list.
        unsafe {
            self.insert(node, deadline_tick);
        }
        // SAFETY: `node` is live and we won `Registering`.
        unsafe { node_home(node) }.store(home.cast_mut(), Ordering::Release);
        // `Release`: a reader that observes `Registered` with `Acquire` also
        // observes `home`.
        state.store(STATE_REGISTERED, Ordering::Release);
    }

    /// Moves up to `limit` registered nodes from `self` to `to`, re-filing
    /// each under its own tick against `to`'s clock and re-pointing its home
    /// to `to_home`.
    ///
    /// # Safety
    ///
    /// `&mut self` and `to` are locked guards of two distinct wheels in the
    /// same lifetime domain (so `to_home` outlives every node currently linked
    /// in `self`), and `to_home` is the address of `to`'s [`TimingWheel`].
    unsafe fn move_to(
        &mut self,
        to: &mut WheelInner,
        to_home: *const TimingWheel,
        limit: usize,
    ) -> MovedNodes {
        let mut moved = MovedNodes {
            earliest_tick: None,
            emptied: false,
        };
        for _ in 0..limit {
            let Some(node) = self.pop_any() else {
                moved.emptied = true;
                return moved;
            };
            // SAFETY: `pop_any` unlinked `node` under this lock, so it was
            // registered and is live, and both wheel locks are held.
            let tick = unsafe { with_node_deadline_tick(node, |tick| *tick) };
            // SAFETY: `to`'s lock is held and `node` is live and on no list.
            unsafe {
                to.insert(node, tick);
            }
            // SAFETY: `node` is live under both locks until deregistered.
            unsafe { node_home(node) }.store(to_home.cast_mut(), Ordering::Release);
            moved.earliest_tick = Some(moved.earliest_tick.map_or(tick, |t| t.min(tick)));
        }
        moved.emptied = self.is_empty();
        moved
    }

    /// Takes `node` off this wheel if still registered on it and marks it
    /// [`NodeState::Done`]. Returns `true` if `node` was unlinked.
    ///
    /// # Safety
    ///
    /// `node` is live and its current home is the wheel guarded by `&mut self`.
    unsafe fn deregister(&mut self, node: NonNull<NodeInner>) -> bool {
        // SAFETY: `node` is live and the lock is held.
        let state = unsafe { node_state(node) };
        match state.load(Ordering::Acquire) {
            STATE_REGISTERED => {
                // SAFETY: a registered node is on the list its `place` names,
                // every node on it is live, and the lock is held.
                unsafe { self.unlink(node) };
                state.store(STATE_DONE, Ordering::Release);
                true
            }
            STATE_DONE => false,
            other => {
                panic!("deregistering a sleep node in state {other} under its home wheel lock")
            }
        }
    }

    /// Fires the next node due at `now_tick`, if any: unlinks it, marks it
    /// [`NodeState::Done`] and returns its waker, if one was registered.
    fn fire_next(&mut self, now_tick: u64) -> Option<Option<Waker>> {
        let node = self.poll(now_tick)?;
        // SAFETY: `poll` just unlinked `node` from `pending` under this lock,
        // so it was registered and remains live until `fire` stores `Done`.
        Some(unsafe { NodeInner::fire(node) })
    }

    fn next_expiration_tick(&self) -> Option<u64> {
        self.next_expiration().map(|expiration| expiration.deadline)
    }

    fn registered(&self) -> usize {
        let lists = core::iter::once(&self.pending).chain(self.slots.iter().flatten());
        // SAFETY: every node on a wheel list is live and `&self` is under the wheel lock.
        lists.map(|list| unsafe { list.len() }).sum()
    }

    fn poll(&mut self, now_tick: u64) -> Option<NonNull<NodeInner>> {
        let now_tick = now_tick.max(self.elapsed);
        loop {
            if let Some(node) = self.pop_pending() {
                return Some(node);
            }
            match self.next_expiration() {
                Some(expiration) if expiration.deadline <= now_tick => {
                    self.process_expiration(&expiration);
                    self.elapsed = expiration.deadline;
                }
                _ => {
                    self.elapsed = now_tick;
                    return None;
                }
            }
        }
    }

    fn next_expiration(&self) -> Option<Expiration> {
        if !self.pending.is_empty() {
            return Some(Expiration {
                level: 0,
                slot: 0,
                deadline: self.elapsed,
            });
        }
        (0..TIMER_WHEEL_LEVELS).find_map(|level| self.level_expiration(level))
    }

    fn level_expiration(&self, level: usize) -> Option<Expiration> {
        let occupied = self.occupied[level];
        if occupied == 0 {
            return None;
        }
        let now = self.elapsed;
        let now_slot = ((now / slot_range(level)) % TIMER_WHEEL_SLOTS as u64) as u32 + 1;
        let slot = (occupied.rotate_right(now_slot).trailing_zeros() + now_slot) as usize
            % TIMER_WHEEL_SLOTS;
        let level_start = now & !(level_range(level) - 1);
        let mut deadline = level_start + slot as u64 * slot_range(level);
        if deadline <= now {
            debug_assert_eq!(level, TIMER_WHEEL_LEVELS - 1);
            deadline = deadline.saturating_add(level_range(level));
        }
        Some(Expiration {
            level,
            slot,
            deadline,
        })
    }

    fn process_expiration(&mut self, expiration: &Expiration) {
        self.occupied[expiration.level] &= !occupied_bit(expiration.slot);
        let mut taken = core::mem::replace(
            &mut self.slots[expiration.level][expiration.slot],
            List::new(),
        );
        // SAFETY: every node on `taken` was on a wheel list and is live, and
        // `&mut self` holds the lock throughout.
        while let Some(node) = unsafe { taken.pop_back() } {
            // SAFETY: `node` is live and the lock is held.
            let when = unsafe { with_node_deadline_tick(node, |tick| *tick) };
            if when <= expiration.deadline {
                // SAFETY: the lock is held and `node` is live and on no list.
                unsafe {
                    self.push_pending(node);
                }
            } else {
                // SAFETY: the lock is held and `node` is live and on no list.
                unsafe {
                    self.file(node, level_for(expiration.deadline, when), when);
                }
            }
        }
    }

    /// # Safety
    ///
    /// The lock is held and `node` is live and on no list.
    unsafe fn insert(&mut self, node: NonNull<NodeInner>, when: u64) {
        if when <= self.elapsed {
            // SAFETY: the lock is held and `node` is live and on no list.
            unsafe {
                self.push_pending(node);
            }
        } else {
            // SAFETY: the lock is held and `node` is live and on no list.
            unsafe {
                self.file(node, level_for(self.elapsed, when), when);
            }
        }
    }

    fn pop_any(&mut self) -> Option<NonNull<NodeInner>> {
        if let Some(node) = self.pop_pending() {
            return Some(node);
        }
        let level = self.occupied.iter().position(|&word| word != 0)?;
        let slot = self.occupied[level].trailing_zeros() as usize;
        let list = &mut self.slots[level][slot];
        // SAFETY: every node on a wheel list is live and `&mut self` is the lock.
        let node = unsafe { list.pop_back() }.expect("an occupied wheel slot holds a node");
        if list.is_empty() {
            self.occupied[level] &= !occupied_bit(slot);
        }
        // SAFETY: `node` is live and the lock is held.
        unsafe {
            with_node_place(node, |place| *place = None);
        }
        Some(node)
    }

    /// # Safety
    ///
    /// The lock is held and `node` is live and on no list.
    unsafe fn file(&mut self, node: NonNull<NodeInner>, level: usize, when: u64) {
        let slot = slot_for(when, level);
        // SAFETY: the lock is held, `node` is live and on no list, and every
        // node in this slot is live.
        unsafe {
            self.slots[level][slot].push_front(node);
        }
        // SAFETY: `node` is live and the lock is held.
        unsafe {
            with_node_place(node, |place| {
                *place = Some(Place::Slot {
                    level: level as u8,
                    slot: slot as u8,
                });
            });
        }
        self.occupied[level] |= occupied_bit(slot);
    }

    /// # Safety
    ///
    /// The lock is held and `node` is live and on no list.
    unsafe fn push_pending(&mut self, node: NonNull<NodeInner>) {
        // SAFETY: the lock is held, `node` is live and on no list, and every
        // node in `pending` is live.
        unsafe {
            self.pending.push_front(node);
        }
        // SAFETY: `node` is live and the lock is held.
        unsafe {
            with_node_place(node, |place| *place = Some(Place::Pending));
        }
    }

    fn pop_pending(&mut self) -> Option<NonNull<NodeInner>> {
        // SAFETY: every node on `pending` is live and `&mut self` is the lock.
        let node = unsafe { self.pending.pop_back() }?;
        // SAFETY: `node` is live and the lock is held.
        unsafe {
            with_node_place(node, |place| *place = None);
        }
        Some(node)
    }

    /// # Safety
    ///
    /// The lock is held and `node` is live and on the list its `place` names.
    unsafe fn unlink(&mut self, node: NonNull<NodeInner>) {
        // SAFETY: `node` is live and the lock is held.
        let place = unsafe { with_node_place(node, Option::take) };
        match place {
            Some(Place::Pending) => {
                // SAFETY: `node` is on `pending`, every node on it is live,
                // and the lock is held.
                unsafe {
                    self.pending.remove(node);
                }
            }
            Some(Place::Slot { level, slot }) => {
                let (level, slot) = (usize::from(level), usize::from(slot));
                let list = &mut self.slots[level][slot];
                // SAFETY: `node` is on this slot's list, every node on it is
                // live, and the lock is held.
                unsafe {
                    list.remove(node);
                }
                if list.is_empty() {
                    self.occupied[level] &= !occupied_bit(slot);
                }
            }
            None => panic!("a registered sleep node is on no wheel list"),
        }
    }

    #[cfg(all(test, not(loom)))]
    fn assert_invariants(&self, home: *const TimingWheel) {
        // SAFETY: `&self` is under the wheel lock and every linked node is live.
        unsafe {
            self.pending.assert_invariants(Place::Pending, home);
        }
        for level in 0..TIMER_WHEEL_LEVELS {
            for slot in 0..TIMER_WHEEL_SLOTS {
                let list = &self.slots[level][slot];
                let bit_set = (self.occupied[level] & occupied_bit(slot)) != 0;
                assert_eq!(
                    !list.is_empty(),
                    bit_set,
                    "occupancy bit mismatch at level {level} slot {slot}"
                );
                // SAFETY: `&self` is under the wheel lock and every linked node is live.
                unsafe {
                    list.assert_invariants(
                        Place::Slot {
                            level: level as u8,
                            slot: slot as u8,
                        },
                        home,
                    );
                }
            }
        }
    }
}

/// One processor's locked hierarchical timing wheel.
///
/// Owns its per-wheel spin lock and fixed slot tables (`TIMER_WHEEL_LEVELS`
/// levels of `TIMER_WHEEL_SLOTS` slots). Allocates nothing and owns no
/// [`SleepNode`].
pub struct TimingWheel {
    inner: SpinMutex<WheelInner>,
}

impl TimingWheel {
    /// An empty wheel advanced to `elapsed`, the owner's current quantum.
    #[cfg(not(loom))]
    pub const fn new(elapsed: u64) -> Self {
        Self {
            inner: SpinMutex::new(WheelInner::new(elapsed)),
        }
    }

    /// An empty wheel advanced to `elapsed`, the owner's current quantum.
    #[cfg(loom)]
    pub fn new(elapsed: u64) -> Self {
        Self {
            inner: SpinMutex::new(WheelInner::new(elapsed)),
        }
    }

    /// Acquires this wheel's spin lock and returns a [`WheelGuard`] tied to the
    /// lifetime of `self`.
    #[inline]
    pub fn lock(&self) -> WheelGuard<'_> {
        WheelGuard {
            wheel: self,
            guard: self.inner.lock(),
        }
    }
}

/// RAII lock guard for a [`TimingWheel`].
///
/// Every operation on the wheel runs while this guard is held. Callers must
/// release the guard before waking any [`Waker`] returned by
/// [`WheelGuard::fire_next`] and before dropping any [`SleepNode`] that is
/// still registered on this wheel.
pub struct WheelGuard<'w> {
    wheel: &'w TimingWheel,
    guard: SpinMutexGuard<'w, WheelInner>,
}

impl<'w> WheelGuard<'w> {
    /// Links `node` under `deadline_tick`, sets this wheel as its home, and
    /// marks it [`NodeState::Registered`].
    ///
    /// A tick the wheel has already passed goes straight to `pending`, to fire
    /// on the owner's next pass.
    ///
    /// # Panics
    ///
    /// Panics if `node` is not [`NodeState::Idle`] (for instance, if it has
    /// already been registered).
    pub fn register(&mut self, node: Pin<&SleepNode<'w>>, deadline_tick: u64) {
        let home = ptr::from_ref(self.wheel);
        let node_ptr = node.get_ref().inner_ptr();
        // SAFETY: `home` is the wheel guarded by `self.guard`, `node` is pinned
        // and invariant in `'w` so `self.wheel` outlives `node`, and
        // `SleepNode::drop` unlinks it before its memory can be reused.
        unsafe { self.guard.register(home, node_ptr, deadline_tick) };
    }

    /// Deregisters `node` from this wheel if it is currently registered on it,
    /// leaving it [`NodeState::Done`].
    ///
    /// Returns `true` if `node` was unlinked from this wheel, or `false` if it
    /// was already [`NodeState::Idle`] or [`NodeState::Done`].
    ///
    /// # Panics
    ///
    /// Panics if `node` is currently registered on a different wheel (use
    /// [`SleepNode::deregister`] when the node's home may have changed).
    pub fn deregister(&mut self, node: &SleepNode<'w>) -> bool {
        match node.inner.state.load(Ordering::Acquire) {
            STATE_IDLE | STATE_DONE => return false,
            STATE_REGISTERED => {}
            other => {
                panic!("cannot deregister sleep node in state {other} under a wheel lock")
            }
        }
        assert!(
            ptr::eq(node.inner.home_raw(), ptr::from_ref(self.wheel)),
            "cannot deregister a sleep node from a wheel other than its home"
        );
        // SAFETY: `node` is live (we hold `&SleepNode`) and its confirmed home
        // is `self.wheel`, whose lock `self.guard` holds.
        unsafe { self.guard.deregister(node.inner_ptr()) }
    }

    /// Fires the next node due at `now_tick`, if any: unlinks it, marks it
    /// [`NodeState::Done`] and returns its waker (if one was registered) for
    /// the caller to wake after releasing this guard.
    pub fn fire_next(&mut self, now_tick: u64) -> Option<Option<Waker>> {
        self.guard.fire_next(now_tick)
    }

    /// The quantum tick at which the wheel next has work: `elapsed` while a
    /// node is pending, else the start of the earliest occupied slot.
    pub fn next_expiration_tick(&self) -> Option<u64> {
        self.guard.next_expiration_tick()
    }

    /// Moves an empty wheel's clock to `elapsed`, for a processor coming back
    /// online after its wheel was emptied.
    ///
    /// # Panics
    ///
    /// Panics if any sleep is still registered on this wheel.
    pub fn restart(&mut self, elapsed: u64) {
        self.guard.restart(elapsed);
    }

    /// Whether no sleep is registered on this wheel.
    pub fn is_empty(&self) -> bool {
        self.guard.is_empty()
    }

    /// The number of registered nodes, by walking every list.
    pub fn registered(&self) -> usize {
        self.guard.registered()
    }

    #[cfg(all(test, not(loom)))]
    fn assert_invariants(&self) {
        self.guard.assert_invariants(ptr::from_ref(self.wheel));
    }
}

impl WheelGuard<'static> {
    /// Moves up to `limit` registered nodes from this `'static` wheel to `to`,
    /// re-filing each under its own tick against `to`'s clock and re-pointing
    /// its home to `to`'s wheel (Linux `migrate_hrtimer_list`).
    ///
    /// Both locks are held by the caller across the batch so concurrent
    /// cancellers wait on this wheel's lock and follow each moved node to
    /// `to`'s wheel.
    ///
    /// # Panics
    ///
    /// Panics if `self` and `to` guard the same wheel.
    pub fn move_to(&mut self, to: &mut WheelGuard<'static>, limit: usize) -> MovedNodes {
        let to_home = ptr::from_ref(to.wheel);
        assert!(
            !ptr::eq(ptr::from_ref(self.wheel), to_home),
            "cannot move nodes from a wheel onto itself"
        );
        // SAFETY: both `self` and `to` are guards of distinct `'static` wheels,
        // so `to_home` outlives every node ever linked in `self`.
        unsafe { self.guard.move_to(&mut to.guard, to_home, limit) }
    }
}

/// A fixed group of `N` timing wheels that share a single lifetime.
///
/// Every wheel in a `WheelGroup` lives and drops together, so nodes registered
/// on any wheel in the group may be migrated between wheels of the same group
/// with [`WheelGroup::move_to`] without requiring `'static` allocation.
pub struct WheelGroup<const N: usize> {
    wheels: [TimingWheel; N],
}

impl<const N: usize> WheelGroup<N> {
    /// Creates `N` empty wheels initialized to the corresponding `elapsed` ticks.
    pub fn new(elapsed: [u64; N]) -> Self {
        Self {
            wheels: core::array::from_fn(|index| TimingWheel::new(elapsed[index])),
        }
    }

    /// Locks wheel `index` in this group.
    #[inline]
    pub fn lock(&self, index: usize) -> WheelGuard<'_> {
        self.wheels[index].lock()
    }

    /// Moves up to `limit` registered nodes from wheel `from` to wheel `to`
    /// within this group, holding both locks for the batch.
    ///
    /// # Panics
    ///
    /// Panics if `from == to` or either index is out of bounds.
    pub fn move_to(&self, from: usize, to: usize, limit: usize) -> MovedNodes {
        assert_ne!(from, to, "cannot move nodes from a wheel onto itself");
        let mut from_guard = self.wheels[from].lock();
        let mut to_guard = self.wheels[to].lock();
        let to_home = ptr::from_ref(&self.wheels[to]);
        // SAFETY: `from` and `to` are distinct wheels inside the same
        // `WheelGroup`, so they share a single lifetime that outlives every
        // `SleepNode` registered on any wheel in `self`.
        unsafe {
            from_guard
                .guard
                .move_to(&mut to_guard.guard, to_home, limit)
        }
    }
}

/// The occupancy bit of `slot` in its level's word.
fn occupied_bit(slot: usize) -> u64 {
    1 << slot
}

/// Ticks one slot of `level` spans.
fn slot_range(level: usize) -> u64 {
    1 << (LEVEL_BITS as usize * level)
}

/// Ticks one rotation of `level` spans.
fn level_range(level: usize) -> u64 {
    1 << (LEVEL_BITS as usize * (level + 1))
}

/// The slot of `level` that tick `when` falls in.
fn slot_for(when: u64, level: usize) -> usize {
    ((when >> (LEVEL_BITS as usize * level)) % TIMER_WHEEL_SLOTS as u64) as usize
}

/// The level a node due at `when` is filed in while the wheel stands at
/// `elapsed`: the highest level whose slot the two differ in, and the top
/// level for anything past the horizon (Tokio `wheel/mod.rs`, `level_for`).
fn level_for(elapsed: u64, when: u64) -> usize {
    const SLOT_MASK: u64 = (1 << LEVEL_BITS) - 1;
    let masked = (elapsed ^ when) | SLOT_MASK;
    if masked >= MAX_DURATION {
        return TIMER_WHEEL_LEVELS - 1;
    }
    masked.ilog2() as usize / LEVEL_BITS as usize
}

#[cfg(all(test, not(loom)))]
mod tests {
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use alloc::vec::Vec;
    use core::pin::{Pin, pin};
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use core::task::Waker;
    use std::sync::{Barrier, mpsc};

    use super::{NodeState, SleepNode, TIMER_WHEEL_LEVELS, TimingWheel, WheelGroup, level_for};

    #[derive(Default)]
    struct CountingWaker {
        wakes: AtomicUsize,
    }

    impl CountingWaker {
        fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }

        fn wakes(&self) -> usize {
            self.wakes.load(Ordering::Acquire)
        }
    }

    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.wakes.fetch_add(1, Ordering::AcqRel);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.wakes.fetch_add(1, Ordering::AcqRel);
        }
    }

    #[test]
    fn moving_a_whole_wheel_takes_every_registered_node_and_forgets_its_deadline() {
        let group = WheelGroup::new([0, 100]);
        let due = pin!(SleepNode::new());
        let near = pin!(SleepNode::new());
        let far = pin!(SleepNode::new());
        let cancelled = pin!(SleepNode::new());
        {
            let mut from = group.lock(0);
            from.register(due.as_ref(), 0);
            from.register(near.as_ref(), 2);
            from.register(far.as_ref(), 300);
            from.register(cancelled.as_ref(), 4);
            assert!(from.deregister(&cancelled));
            assert!(!from.deregister(&cancelled));
            assert_eq!(from.registered(), 3);
            from.assert_invariants();
        }

        // One node per batch: each batch but the last leaves some behind.
        let mut batches = 0;
        let mut earliest = None;
        loop {
            let moved = group.move_to(0, 1, 1);
            batches += 1;
            if let Some(tick) = moved.earliest_tick {
                earliest = Some(earliest.map_or(tick, |prev: u64| prev.min(tick)));
            }
            if moved.emptied {
                let from = group.lock(0);
                assert_eq!(from.next_expiration_tick(), None);
                assert_eq!(from.registered(), 0);
                from.assert_invariants();
                break;
            }
        }
        assert_eq!(batches, 3);
        assert_eq!(earliest, Some(0));

        for node in [&due, &near, &far] {
            assert_eq!(node.state(), NodeState::Registered);
        }
        assert_eq!(cancelled.state(), NodeState::Done);

        let mut to = group.lock(1);
        to.assert_invariants();
        assert_eq!(to.registered(), 3);
        assert_eq!(to.next_expiration_tick(), Some(100));
        assert!(to.fire_next(100).is_some());
        assert!(to.fire_next(100).is_some());
        assert!(to.fire_next(299).is_none());
        assert!(to.fire_next(300).is_some());
        assert_eq!(to.registered(), 0);
        to.assert_invariants();
        for node in [&due, &near, &far] {
            assert_eq!(node.state(), NodeState::Done);
        }
    }

    #[test]
    fn a_node_deregisters_from_the_wheel_it_was_moved_to() {
        let group = WheelGroup::new([0, 0]);
        let node = pin!(SleepNode::new());
        group.lock(0).register(node.as_ref(), 7);
        assert!(group.move_to(0, 1, usize::MAX).emptied);

        node.deregister();

        assert_eq!(node.state(), NodeState::Done);
        assert_eq!(group.lock(1).registered(), 0);
        assert_eq!(group.lock(1).next_expiration_tick(), None);
        group.lock(1).assert_invariants();
    }

    #[test]
    fn dropping_a_registered_node_unlinks_it_automatically() {
        let wheel = TimingWheel::new(0);
        {
            let node = pin!(SleepNode::new());
            wheel.lock().register(node.as_ref(), 42);
            assert_eq!(wheel.lock().registered(), 1);
        }
        let guard = wheel.lock();
        assert_eq!(guard.registered(), 0);
        assert_eq!(guard.next_expiration_tick(), None);
        guard.assert_invariants();
    }

    #[test]
    fn level_for_files_each_level_by_its_highest_differing_slot() {
        for tick in 1..64 {
            assert_eq!(level_for(0, tick), 0);
        }
        for level in 1..TIMER_WHEEL_LEVELS {
            let start = 1_u64 << (6 * level);
            assert_eq!(level_for(0, start), level);
            assert_eq!(level_for(0, start * 2 - 1), level);
        }
        assert_eq!(level_for(0, 1 << 36), TIMER_WHEEL_LEVELS - 1);
        assert_eq!(level_for(0, u64::MAX), TIMER_WHEEL_LEVELS - 1);
    }

    #[test]
    fn an_entry_expires_at_its_tick_and_not_before() {
        let wheel = TimingWheel::new(0);
        let node = pin!(SleepNode::new());
        {
            let mut guard = wheel.lock();
            guard.register(node.as_ref(), 3);
            assert!(guard.fire_next(2).is_none());
            assert!(guard.fire_next(3).is_some());
            assert_eq!(node.state(), NodeState::Done);
            assert!(guard.fire_next(3).is_none());
            assert_eq!(guard.registered(), 0);
            guard.assert_invariants();
        }
    }

    #[test]
    fn a_higher_level_entry_cascades_down_and_expires_at_its_tick() {
        let wheel = TimingWheel::new(0);
        let node = pin!(SleepNode::new());
        {
            let mut guard = wheel.lock();
            guard.register(node.as_ref(), 300);
            assert_eq!(guard.next_expiration_tick(), Some(256));

            assert!(guard.fire_next(299).is_none());
            assert_eq!(guard.registered(), 1);
            assert_eq!(guard.next_expiration_tick(), Some(300));
            assert!(guard.fire_next(300).is_some());
            assert_eq!(guard.registered(), 0);
            guard.assert_invariants();
        }
    }

    #[test]
    fn a_deregistered_entry_never_fires_and_leaves_its_slot_empty() {
        let wheel = TimingWheel::new(0);
        let node = pin!(SleepNode::new());
        {
            let mut guard = wheel.lock();
            guard.register(node.as_ref(), 2);
            assert!(guard.deregister(&node));
            assert_eq!(node.state(), NodeState::Done);
            assert_eq!(guard.next_expiration_tick(), None);
            assert!(guard.fire_next(2).is_none());
            assert_eq!(guard.registered(), 0);
            guard.assert_invariants();
        }
    }

    #[test]
    fn the_next_expiration_moves_on_once_the_front_entry_is_deregistered() {
        let wheel = TimingWheel::new(0);
        let front = pin!(SleepNode::new());
        let back = pin!(SleepNode::new());
        {
            let mut guard = wheel.lock();
            guard.register(front.as_ref(), 2);
            guard.register(back.as_ref(), 4);
            assert_eq!(guard.next_expiration_tick(), Some(2));

            assert!(guard.deregister(&front));
            assert_eq!(guard.next_expiration_tick(), Some(4));
            assert!(guard.fire_next(3).is_none());
            assert!(guard.fire_next(4).is_some());
            assert_eq!(back.state(), NodeState::Done);
            guard.assert_invariants();
        }
    }

    #[test]
    fn the_next_expiration_is_found_on_every_level() {
        for level in 0..TIMER_WHEEL_LEVELS {
            let wheel = TimingWheel::new(0);
            let node = pin!(SleepNode::new());
            let slot_start = if level == 0 { 0 } else { 1_u64 << (6 * level) };
            let when = slot_start + 10;
            {
                let mut guard = wheel.lock();
                guard.register(node.as_ref(), when);

                let expected = if level == 0 { when } else { slot_start };
                assert_eq!(
                    guard.next_expiration_tick(),
                    Some(expected),
                    "level {level}"
                );
                assert!(guard.fire_next(when - 1).is_none(), "level {level}");
                assert_eq!(guard.next_expiration_tick(), Some(when), "level {level}");
                assert!(guard.fire_next(when).is_some(), "level {level}");
                assert_eq!(guard.next_expiration_tick(), None, "level {level}");
                guard.assert_invariants();
            }
        }
    }

    #[test]
    fn a_deadline_past_the_horizon_wraps_the_top_level() {
        let wheel = TimingWheel::new(0);
        let node = pin!(SleepNode::new());
        let when = (1_u64 << 37) + 5;
        {
            let mut guard = wheel.lock();
            guard.register(node.as_ref(), when);

            assert_eq!(guard.next_expiration_tick(), Some(1 << 36));
            assert!(guard.fire_next(1 << 36).is_none());
            assert_eq!(guard.next_expiration_tick(), Some(1 << 37));
            assert!(guard.fire_next(1 << 37).is_none());
            assert_eq!(guard.next_expiration_tick(), Some(when));
            assert!(guard.fire_next(when).is_some());
            assert_eq!(guard.registered(), 0);
            guard.assert_invariants();
        }
    }

    #[test]
    fn an_entry_cancelled_from_pending_while_a_batch_is_out_never_fires() {
        let wheel = TimingWheel::new(0);
        let first = pin!(SleepNode::new());
        let second = pin!(SleepNode::new());
        {
            let mut guard = wheel.lock();
            guard.register(first.as_ref(), 5);
            guard.register(second.as_ref(), 5);

            assert!(guard.fire_next(5).is_some());
            let (fired, waiting) = if first.state() == NodeState::Done {
                (&first, &second)
            } else {
                (&second, &first)
            };
            assert_eq!(fired.state(), NodeState::Done);
            assert_eq!(waiting.state(), NodeState::Registered);
            assert_eq!(guard.registered(), 1);

            assert!(guard.deregister(waiting));
            assert_eq!(guard.registered(), 0);
            assert!(guard.fire_next(5).is_none());
            assert_eq!(waiting.state(), NodeState::Done);
            guard.assert_invariants();
        }
    }

    #[test]
    fn a_tick_the_wheel_has_passed_is_filed_pending() {
        let wheel = TimingWheel::new(100);
        let at_elapsed = pin!(SleepNode::new());
        let behind = pin!(SleepNode::new());
        {
            let mut guard = wheel.lock();
            guard.register(at_elapsed.as_ref(), 100);
            guard.register(behind.as_ref(), 50);

            assert_eq!(guard.registered(), 2);
            assert_eq!(guard.next_expiration_tick(), Some(100));
            assert!(guard.fire_next(100).is_some());
            assert!(guard.fire_next(100).is_some());
            assert!(guard.fire_next(100).is_none());
            assert_eq!(at_elapsed.state(), NodeState::Done);
            assert_eq!(behind.state(), NodeState::Done);
            guard.assert_invariants();
        }
    }

    #[test]
    fn restart_moves_empty_wheel_clock_forward() {
        let wheel = TimingWheel::new(10);
        let node = pin!(SleepNode::new());
        wheel.lock().restart(500);
        wheel.lock().register(node.as_ref(), 505);
        assert!(wheel.lock().fire_next(504).is_none());
        assert!(wheel.lock().fire_next(505).is_some());
    }

    #[test]
    fn deregister_on_idle_node_is_a_noop() {
        let node = SleepNode::new();
        node.deregister();
        assert_eq!(node.state(), NodeState::Idle);
    }

    #[test]
    #[should_panic(expected = "cannot register sleep node")]
    fn registering_an_already_registered_node_panics() {
        let wheel = TimingWheel::new(0);
        let node = pin!(SleepNode::new());
        wheel.lock().register(node.as_ref(), 10);
        wheel.lock().register(node.as_ref(), 20);
    }

    #[test]
    #[should_panic(expected = "cannot deregister a sleep node from a wheel other than its home")]
    fn deregistering_from_wrong_wheel_panics() {
        let group = WheelGroup::new([0, 0]);
        let node = pin!(SleepNode::new());
        group.lock(0).register(node.as_ref(), 10);
        group.lock(1).deregister(&node);
    }

    #[test]
    fn reentrant_waker_cancels_sibling_registers_new_and_fires_without_deadlock() {
        let wheel = TimingWheel::new(0);
        let first = Box::pin(SleepNode::new());
        let sibling = Box::pin(SleepNode::new());
        let follow_up = Box::pin(SleepNode::new());
        let follow_up_waker = CountingWaker::new();

        let ran = AtomicBool::new(false);
        let follow_waker_handle = Waker::from(follow_up_waker.clone());
        let waker_counter = CountingWaker::new();
        first.register_waker(&Waker::from(waker_counter.clone()));
        {
            let mut guard = wheel.lock();
            guard.register(first.as_ref(), 5);
            guard.register(sibling.as_ref(), 10);
            guard.assert_invariants();
        }

        let maybe_waker = wheel.lock().fire_next(5).expect("first must fire");
        assert!(first.is_complete());
        // Simulate a re-entrant waker callback running right after releasing
        // the wheel lock.
        if let Some(w) = maybe_waker {
            w.wake();
            // Drop the fired node, cancel its sibling, register a new node,
            // and fire the new node re-entrantly.
            drop(first);
            drop(sibling);
            follow_up.register_waker(&follow_waker_handle);
            wheel.lock().register(follow_up.as_ref(), 6);
            if let Some(Some(w2)) = wheel.lock().fire_next(6) {
                w2.wake();
            }
            ran.store(true, Ordering::Release);
        }

        assert!(ran.load(Ordering::Acquire));
        assert_eq!(waker_counter.wakes(), 1);
        assert_eq!(follow_up_waker.wakes(), 1);
        assert_eq!(wheel.lock().registered(), 0);
        wheel.lock().assert_invariants();
    }

    #[test]
    fn reentrant_arc_waker_mutates_wheel_during_wake() {
        let group = Arc::new(WheelGroup::new([0]));
        let woken_follow = CountingWaker::new();

        struct WakerMutatingWheel {
            group: Arc<WheelGroup<1>>,
            ran: AtomicBool,
            follow_waker: Waker,
        }

        impl Wake for WakerMutatingWheel {
            fn wake(self: Arc<Self>) {
                let follow = pin!(SleepNode::new());
                follow.register_waker(&self.follow_waker);
                self.group.lock(0).register(follow.as_ref(), 5);
                let next = self
                    .group
                    .lock(0)
                    .fire_next(5)
                    .expect("re-entrant node must fire");
                if let Some(w) = next {
                    w.wake();
                }
                self.ran.store(true, Ordering::Release);
            }
        }

        let reentrant = Arc::new(WakerMutatingWheel {
            group: group.clone(),
            ran: AtomicBool::new(false),
            follow_waker: Waker::from(woken_follow.clone()),
        });
        let node = pin!(SleepNode::new());
        node.register_waker(&Waker::from(reentrant.clone()));
        group.lock(0).register(node.as_ref(), 3);

        let waker = group.lock(0).fire_next(3).expect("node must fire");
        if let Some(w) = waker {
            w.wake();
        }

        assert!(reentrant.ran.load(Ordering::Acquire));
        assert_eq!(woken_follow.wakes(), 1);
        assert_eq!(group.lock(0).registered(), 0);
        group.lock(0).assert_invariants();
    }

    /// Concurrent firing on one thread while another thread either drops
    /// (cancels) or waits on and drops `Pin<Box<SleepNode>>`s. Exercises
    /// Stacked Borrows, Tree Borrows, and strict provenance under Miri.
    #[test]
    fn concurrent_fire_and_cancel_preserve_invariants() {
        const ROUNDS: usize = if cfg!(miri) { 12 } else { 2_000 };
        const BATCH: usize = if cfg!(miri) { 4 } else { 16 };

        let wheel = TimingWheel::new(0);
        let done = AtomicBool::new(false);
        let woken_twice = AtomicUsize::new(0);

        std::thread::scope(|scope| {
            let (tx, rx) = mpsc::channel::<(usize, Arc<CountingWaker>, Pin<Box<SleepNode<'_>>>)>();

            let canceller = scope.spawn(|| {
                for (idx, counter, node) in rx {
                    if idx % 2 == 0 {
                        // Cancel/drop racing with firer.
                        drop(node);
                    } else {
                        // Wait for wake, verify complete, then drop.
                        while counter.wakes() == 0 {
                            std::thread::yield_now();
                        }
                        assert!(node.is_complete(), "woken node must observe complete state");
                        drop(node);
                    }
                    if counter.wakes() > 1 {
                        woken_twice.fetch_add(1, Ordering::AcqRel);
                    }
                }
                done.store(true, Ordering::Release);
            });

            let mut tick = 0u64;
            for round in 0..ROUNDS {
                for slot in 0..BATCH {
                    let counter = CountingWaker::new();
                    let waker = Waker::from(counter.clone());
                    let node = Box::pin(SleepNode::new());
                    node.register_waker(&waker);
                    let due = tick + 1 + ((round + slot) as u64 % 4);
                    wheel.lock().register(node.as_ref(), due);
                    tx.send((round * BATCH + slot, counter, node))
                        .expect("canceller channel open");
                }
                tick += 2;
                loop {
                    let next = wheel.lock().fire_next(tick);
                    match next {
                        Some(Some(w)) => w.wake(),
                        Some(None) => {}
                        None => break,
                    }
                }
            }
            drop(tx);

            while !done.load(Ordering::Acquire) {
                tick += 4;
                loop {
                    let next = wheel.lock().fire_next(tick);
                    match next {
                        Some(Some(w)) => w.wake(),
                        Some(None) => {}
                        None => break,
                    }
                }
                std::thread::yield_now();
            }

            canceller.join().expect("canceller panicked");
        });

        assert_eq!(woken_twice.load(Ordering::Acquire), 0);
        let guard = wheel.lock();
        assert_eq!(guard.registered(), 0);
        guard.assert_invariants();
    }

    /// Concurrent re-registration of fresh wakers while the firer fires the
    /// node. Proves that `FIRING` before `AtomicWaker::take` never loses a
    /// wake.
    #[test]
    fn concurrent_waker_reregister_and_fire_never_loses_wake() {
        const ROUNDS: usize = if cfg!(miri) { 8 } else { 1_000 };

        let wheel = TimingWheel::new(0);
        for round in 0..ROUNDS {
            let tick = (round as u64 + 1) * 2;
            let node = pin!(SleepNode::new());
            let initial = CountingWaker::new();
            node.register_waker(&Waker::from(initial));
            wheel.lock().register(node.as_ref(), tick);

            let start = Barrier::new(2);
            std::thread::scope(|scope| {
                let firer = scope.spawn(|| {
                    start.wait();
                    loop {
                        match wheel.lock().fire_next(tick) {
                            Some(Some(w)) => {
                                w.wake();
                                break;
                            }
                            Some(None) => break,
                            None => std::thread::yield_now(),
                        }
                    }
                });

                start.wait();
                let mut repolls = round % 4;
                loop {
                    let fresh = CountingWaker::new();
                    let waker = Waker::from(fresh.clone());
                    node.register_waker(&waker);
                    if node.is_complete() {
                        break;
                    }
                    if repolls > 0 {
                        repolls -= 1;
                        continue;
                    }
                    while fresh.wakes() == 0 && !node.is_complete() {
                        std::thread::yield_now();
                    }
                    if node.is_complete() {
                        break;
                    }
                }

                firer.join().expect("firer panicked");
            });

            assert_eq!(node.state(), NodeState::Done);
        }
        let guard = wheel.lock();
        assert_eq!(guard.registered(), 0);
        guard.assert_invariants();
    }

    /// Concurrent wheel hand-over (`WheelGroup::move_to`), firing on the
    /// destination wheel, and cancellation/drop across threads.
    #[test]
    fn concurrent_migration_cancel_and_fire_under_miri() {
        const ROUNDS: usize = if cfg!(miri) { 6 } else { 128 };
        const NODES: usize = if cfg!(miri) { 8 } else { 64 };

        let group = WheelGroup::new([0, 0]);
        let mut tick = 0u64;

        for round in 0..ROUNDS {
            let mut nodes: Vec<(usize, Arc<CountingWaker>, Pin<Box<SleepNode<'_>>>)> =
                Vec::with_capacity(NODES);
            for i in 0..NODES {
                let counter = CountingWaker::new();
                let node = Box::pin(SleepNode::new());
                node.register_waker(&Waker::from(counter.clone()));
                let due = tick + 1 + ((round + i) as u64 % 8);
                group.lock(0).register(node.as_ref(), due);
                nodes.push((i, counter, node));
            }

            let done = AtomicBool::new(false);
            let start = Barrier::new(3);
            let base_tick = tick;

            std::thread::scope(|scope| {
                let firer = scope.spawn(|| {
                    start.wait();
                    let mut now = base_tick;
                    while !done.load(Ordering::Acquire) {
                        now += 2;
                        loop {
                            match group.lock(1).fire_next(now) {
                                Some(Some(w)) => w.wake(),
                                Some(None) => {}
                                None => break,
                            }
                        }
                        std::thread::yield_now();
                    }
                });

                let migrator = scope.spawn(|| {
                    start.wait();
                    while !group.move_to(0, 1, 2).emptied {
                        std::thread::yield_now();
                    }
                });

                start.wait();
                for (i, counter, node) in nodes {
                    if i % 2 == 0 {
                        drop(node);
                    } else {
                        while counter.wakes() == 0 {
                            std::thread::yield_now();
                        }
                        assert!(node.is_complete());
                        drop(node);
                    }
                    assert!(counter.wakes() <= 1, "waker woken more than once");
                }
                done.store(true, Ordering::Release);

                migrator.join().expect("migrator panicked");
                firer.join().expect("firer panicked");
            });

            tick += 16;
            group.lock(0).assert_invariants();
            group.lock(1).assert_invariants();
            assert_eq!(group.lock(0).registered(), 0);
            assert_eq!(group.lock(1).registered(), 0);
        }
    }

    /// Concurrent stack-pinned `Drop` vs firing to specifically stress
    /// `Drop::drop(&mut self)` aliasing under Stacked Borrows and Tree Borrows.
    #[test]
    fn stack_pinned_drop_racing_fire_is_miri_clean() {
        const ROUNDS: usize = if cfg!(miri) { 16 } else { 512 };

        let wheel = TimingWheel::new(0);
        for round in 0..ROUNDS {
            let tick = round as u64 + 1;
            let start = Barrier::new(2);
            let registered = AtomicBool::new(false);

            std::thread::scope(|scope| {
                let firer = scope.spawn(|| {
                    start.wait();
                    while !registered.load(Ordering::Acquire) {
                        std::thread::yield_now();
                    }
                    if let Some(Some(w)) = wheel.lock().fire_next(tick) {
                        w.wake();
                    }
                });

                {
                    let node = pin!(SleepNode::new());
                    let counter = CountingWaker::new();
                    node.register_waker(&Waker::from(counter));
                    wheel.lock().register(node.as_ref(), tick);
                    start.wait();
                    registered.store(true, Ordering::Release);
                    // `node` drops right here on the stack while `firer` races
                    // to unlink and fire it.
                }

                firer.join().expect("firer panicked");
            });

            assert_eq!(wheel.lock().registered(), 0);
        }
        wheel.lock().assert_invariants();
    }
}
