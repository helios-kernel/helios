//! Intrusive doubly-linked waiter list and per-object IRQ-safe spin lock shared
//! by the synchronization primitives in [`crate::runtime`].
//!
//! # Concurrency contract
//!
//! - [`IrqSafeMutex`] masks interrupts on the calling processor via
//!   [`helios_hal::critical_section::with_local_interrupts_masked`] before
//!   acquiring its per-object [`spin::Mutex`]. It takes no machine-wide
//!   critical section.
//! - [`WaitList`] is mutated only while its owning lock is held. Neither
//!   linking, unlinking, nor popping allocates, calls a [`Waker`], or drops a
//!   [`Waker`]: callers move any displaced or popped wakers out of the lock
//!   and wake or drop them afterwards.
//! - Each [`WaitNode`] is `!Unpin` and pinned while linked in a [`WaitList`].
//!   Its `state` atomic lets `Drop` and `poll` fast-path without locking when
//!   a node is not linked.

use core::cell::UnsafeCell;
use core::marker::PhantomPinned;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU8, Ordering};
use core::task::Waker;

use helios_hal::critical_section::with_local_interrupts_masked;
use spin::Mutex as SpinMutex;

/// Maximum wakers popped per lock acquisition into a stack batch so wake paths
/// never allocate and hold per-object locks for bounded O(1) time.
pub(crate) const WAKE_BATCH: usize = 16;

/// Node is not linked in any [`WaitList`] and carries no pending wake.
pub(crate) const STATE_IDLE: u8 = 0;
/// Node is currently linked in a [`WaitList`] with its waker stored.
pub(crate) const STATE_PARKED: u8 = 1;
/// Node was unlinked and woken to claim a banked permit on a [`crate::Notify`].
pub(crate) const STATE_WOKEN_PERMIT: u8 = 2;
/// Node was unlinked and woken by a broadcast on a [`crate::Notify`] or
/// [`crate::ProgressSignal`].
pub(crate) const STATE_WOKEN_BROADCAST: u8 = 3;
/// Node was unlinked and directly handed lock ownership on a [`crate::RawMutex`]
/// or [`crate::RawRwLock`].
pub(crate) const STATE_GRANTED: u8 = 4;
/// Terminal state after a one-shot lock future has handed out its lease.
pub(crate) const STATE_DONE: u8 = 5;

/// Per-object spin lock that masks local processor interrupts while held.
///
/// Used by primitives whose wake paths can be entered from interrupt context
/// ([`crate::Notify`] and [`crate::ProgressSignal`]). Cross-processor
/// exclusion stays on this object's own spin word; nothing touches the
/// machine-wide critical section.
pub(crate) struct IrqSafeMutex<T> {
    value: SpinMutex<T>,
}

impl<T> IrqSafeMutex<T> {
    pub(crate) const fn new(value: T) -> Self {
        Self {
            value: SpinMutex::new(value),
        }
    }

    #[inline]
    pub(crate) fn with<R>(&self, act: impl FnOnce(&mut T) -> R) -> R {
        with_local_interrupts_masked(|| act(&mut self.value.lock()))
    }
}

struct WaitNodeInner {
    prev: Option<NonNull<WaitNode>>,
    next: Option<NonNull<WaitNode>>,
    waker: Option<Waker>,
    /// Broadcast generation (for `Notify` / `ProgressSignal`) or waiter kind
    /// (for `RawRwLock`).
    tag: u64,
}

/// Intrusive waiter node embedded directly in a pinned future or pinned slot.
pub(crate) struct WaitNode {
    pub(crate) state: AtomicU8,
    inner: UnsafeCell<WaitNodeInner>,
    _pinned: PhantomPinned,
}

// SAFETY: `WaitNode::inner` is read and written only under the owning
// `WaitList`'s mutex, `Waker` is `Send`, and `state` is atomic.
unsafe impl Send for WaitNode {}

// SAFETY: `WaitNode::inner` is never accessed through `&WaitNode` without
// holding the owning `WaitList`'s mutex, and `state` is atomic.
unsafe impl Sync for WaitNode {}

impl WaitNode {
    pub(crate) const fn new() -> Self {
        Self {
            state: AtomicU8::new(STATE_IDLE),
            inner: UnsafeCell::new(WaitNodeInner {
                prev: None,
                next: None,
                waker: None,
                tag: 0,
            }),
            _pinned: PhantomPinned,
        }
    }
}

/// Intrusive FIFO doubly-linked list of parked [`WaitNode`]s.
pub(crate) struct WaitList {
    head: Option<NonNull<WaitNode>>,
    tail: Option<NonNull<WaitNode>>,
    len: usize,
}

// SAFETY: `WaitList` is only accessed through its owning mutex, and every
// linked `WaitNode` is `Send`.
unsafe impl Send for WaitList {}

impl WaitList {
    pub(crate) const fn new() -> Self {
        Self {
            head: None,
            tail: None,
            len: 0,
        }
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// Returns the `tag` of the head node without unlinking it.
    ///
    /// # Safety
    ///
    /// Every node currently linked in `self` must still be alive.
    #[inline]
    pub(crate) unsafe fn peek_front_tag(&self) -> Option<u64> {
        let head = self.head?;
        // SAFETY: caller guarantees linked nodes are alive and `self` is locked.
        let inner = unsafe { node_inner(head) };
        Some(inner.tag)
    }

    /// Links `node` at the tail of `self`, storing `waker` and `tag`, and
    /// transitions `node.state` to [`STATE_PARKED`].
    ///
    /// Returns any previously stored waker so the caller can drop it outside
    /// the lock.
    ///
    /// # Safety
    ///
    /// `node` must be pinned at a stable address until unlinked from `self`,
    /// must not currently be linked in any [`WaitList`], and every node
    /// already in `self` must be alive.
    pub(crate) unsafe fn push_back(
        &mut self,
        node: NonNull<WaitNode>,
        waker: Waker,
        tag: u64,
    ) -> Option<Waker> {
        // SAFETY: caller guarantees `node` is alive and exclusively accessed under the lock.
        let state = unsafe { node_state(node) };
        debug_assert_ne!(
            state.load(Ordering::Relaxed),
            STATE_PARKED,
            "WaitNode pushed while already parked"
        );

        let old_tail = self.tail;
        // SAFETY: caller guarantees `node` is alive and `self` is locked.
        let inner = unsafe { node_inner(node) };
        inner.prev = old_tail;
        inner.next = None;
        inner.tag = tag;
        let displaced = inner.waker.replace(waker);

        if let Some(tail) = old_tail {
            // SAFETY: `tail` is linked in `self`, hence alive and locked.
            let tail_inner = unsafe { node_inner(tail) };
            tail_inner.next = Some(node);
        } else {
            self.head = Some(node);
        }
        self.tail = Some(node);
        self.len += 1;

        state.store(STATE_PARKED, Ordering::Release);
        displaced
    }

    /// Updates the stored waker of an already-parked `node` if `waker` would
    /// not wake the same task, returning the displaced waker to drop outside
    /// the lock.
    ///
    /// # Safety
    ///
    /// `node` must currently be linked in `self`.
    pub(crate) unsafe fn update_waker(
        &mut self,
        node: NonNull<WaitNode>,
        waker: &Waker,
    ) -> Option<Waker> {
        // SAFETY: `node` is linked in `self`, hence alive and locked.
        let inner = unsafe { node_inner(node) };
        if inner
            .waker
            .as_ref()
            .is_some_and(|stored| stored.will_wake(waker))
        {
            return None;
        }
        inner.waker.replace(waker.clone())
    }

    /// Removes `node` from `self`, sets `node.state` to [`STATE_IDLE`], and
    /// returns its stored waker so the caller can drop it outside the lock.
    ///
    /// # Safety
    ///
    /// `node` must currently be linked in `self`, and every node linked in
    /// `self` must be alive.
    pub(crate) unsafe fn unlink(&mut self, node: NonNull<WaitNode>) -> Option<Waker> {
        // SAFETY: `node` is linked in `self`, hence alive and locked.
        let inner = unsafe { node_inner(node) };
        let prev = inner.prev.take();
        let next = inner.next.take();
        let waker = inner.waker.take();

        if let Some(prev_node) = prev {
            // SAFETY: `prev_node` is linked in `self`, hence alive and locked.
            let prev_inner = unsafe { node_inner(prev_node) };
            prev_inner.next = next;
        } else {
            self.head = next;
        }

        if let Some(next_node) = next {
            // SAFETY: `next_node` is linked in `self`, hence alive and locked.
            let next_inner = unsafe { node_inner(next_node) };
            next_inner.prev = prev;
        } else {
            self.tail = prev;
        }

        self.len -= 1;

        // SAFETY: `node` is still alive while unlinking under the lock.
        let state = unsafe { node_state(node) };
        state.store(STATE_IDLE, Ordering::Release);
        waker
    }

    /// Pops the head node, transitions its state to `next_state` with
    /// `Release` ordering as its final access to the node, and returns its
    /// waker.
    ///
    /// # Safety
    ///
    /// Every node linked in `self` must be alive.
    pub(crate) unsafe fn pop_front(&mut self, next_state: u8) -> Option<Waker> {
        let head = self.head?;
        // SAFETY: `head` is linked in `self`, hence alive and locked.
        let inner = unsafe { node_inner(head) };
        let next = inner.next.take();
        inner.prev = None;
        let waker = inner.waker.take();

        self.head = next;
        if let Some(next_node) = next {
            // SAFETY: `next_node` is linked in `self`, hence alive and locked.
            let next_inner = unsafe { node_inner(next_node) };
            next_inner.prev = None;
        } else {
            self.tail = None;
        }
        self.len -= 1;

        // SAFETY: `head` stays alive until this `Release` store publishes that
        // the list has finished touching it.
        let state = unsafe { node_state(head) };
        state.store(next_state, Ordering::Release);
        waker
    }
}

/// # Safety
///
/// The caller must hold the lock that owns `node`'s list, and `node` must be
/// alive and properly aligned.
#[inline]
unsafe fn node_inner<'a>(node: NonNull<WaitNode>) -> &'a mut WaitNodeInner {
    // SAFETY: caller guarantees `node` is alive and properly aligned.
    let cell = unsafe { &(*node.as_ptr()).inner };
    // SAFETY: caller holds the owning list's lock, giving exclusive mutable access.
    unsafe { &mut *cell.get() }
}

/// # Safety
///
/// `node` must be alive and properly aligned.
#[inline]
unsafe fn node_state<'a>(node: NonNull<WaitNode>) -> &'a AtomicU8 {
    // SAFETY: caller guarantees `node` is alive and properly aligned.
    unsafe { &(*node.as_ptr()).state }
}
