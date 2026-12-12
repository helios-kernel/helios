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
use core::task::Waker;

use helios_hal::critical_section::with_local_interrupts_masked;

use crate::sync_prim::{AtomicU8, Ordering, SpinMutex};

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
    #[cfg(not(loom))]
    pub(crate) const fn new(value: T) -> Self {
        Self {
            value: SpinMutex::new(value),
        }
    }

    #[cfg(loom)]
    pub(crate) fn new(value: T) -> Self {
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
    #[cfg(not(loom))]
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

    #[cfg(loom)]
    pub(crate) fn new() -> Self {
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

    /// Returns a non-null pointer to this pinned node while preserving
    /// interior-mutability provenance over its `UnsafeCell` and atomic fields.
    #[inline]
    pub(crate) fn ptr(&self) -> NonNull<WaitNode> {
        let raw = (&raw const *self).cast_mut();
        // SAFETY: `self` is a valid reference, so its address is non-null.
        unsafe { NonNull::new_unchecked(raw) }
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

    #[cfg(test)]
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
        #[cfg(debug_assertions)]
        // SAFETY: `self` is locked and every linked node is alive.
        unsafe {
            self.assert_invariants();
        }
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
        #[cfg(debug_assertions)]
        // SAFETY: `self` is locked and every remaining linked node is alive.
        unsafe {
            self.assert_invariants();
        }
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
        // SAFETY: caller guarantees every linked node in `self` is alive.
        let deferred = unsafe { self.pop_front_deferred() }?;
        // SAFETY: `deferred` was just popped under the lock and stays alive
        // until its `Release` state transition completes.
        unsafe { deferred.commit(next_state) }
    }

    /// Unlinks the head node while leaving its `state` at [`STATE_PARKED`] so
    /// the caller can publish lock-ownership state updates before releasing the
    /// waiter via [`DeferredWake::commit`].
    ///
    /// While `state` remains [`STATE_PARKED`], a concurrent `poll` or `Drop`
    /// on the waiter must acquire the list lock before touching or freeing the
    /// node, keeping the popped [`WaitNode`] alive until `commit` runs under
    /// that same lock.
    ///
    /// # Safety
    ///
    /// Every node linked in `self` must be alive, and the caller must call
    /// [`DeferredWake::commit`] before releasing the lock owning `self`.
    pub(crate) unsafe fn pop_front_deferred(&mut self) -> Option<DeferredWake> {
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

        #[cfg(debug_assertions)]
        // SAFETY: `self` is locked and every remaining linked node is alive.
        unsafe {
            self.assert_invariants();
        }

        Some(DeferredWake { node: head, waker })
    }

    /// Verifies structural doubly-linked list invariants in debug builds
    /// (including Miri and unit test runs).
    ///
    /// # Safety
    ///
    /// The caller must hold the lock owning `self` and every linked node must
    /// be alive.
    #[cfg(debug_assertions)]
    unsafe fn assert_invariants(&self) {
        if self.len == 0 {
            debug_assert!(self.head.is_none(), "empty WaitList has non-null head");
            debug_assert!(self.tail.is_none(), "empty WaitList has non-null tail");
            return;
        }
        debug_assert!(self.head.is_some(), "non-empty WaitList has null head");
        debug_assert!(self.tail.is_some(), "non-empty WaitList has null tail");

        let mut count = 0usize;
        let mut prev = None;
        let mut cur = self.head;
        while let Some(node) = cur {
            count += 1;
            debug_assert!(
                count <= self.len,
                "WaitList cycle or length undercount detected"
            );
            // SAFETY: caller holds the owning lock and every linked node is alive.
            let state = unsafe { node_state(node) };
            debug_assert_eq!(
                state.load(Ordering::Relaxed),
                STATE_PARKED,
                "linked WaitNode is not in STATE_PARKED"
            );
            // SAFETY: caller holds the owning lock and every linked node is alive.
            let inner = unsafe { node_inner(node) };
            debug_assert_eq!(
                inner.prev, prev,
                "WaitList back-link does not match predecessor"
            );
            prev = Some(node);
            cur = inner.next;
        }
        debug_assert_eq!(count, self.len, "WaitList length does not match node count");
        debug_assert_eq!(prev, self.tail, "WaitList tail does not match last node");
    }
}

/// A node unlinked by [`WaitList::pop_front_deferred`] whose terminal state
/// store is deferred until the caller finishes updating lock ownership state.
pub(crate) struct DeferredWake {
    node: NonNull<WaitNode>,
    waker: Option<Waker>,
}

impl DeferredWake {
    /// Publishes `next_state` with `Release` ordering as the final access to
    /// the popped [`WaitNode`] and returns its stored [`Waker`].
    ///
    /// # Safety
    ///
    /// The caller must still hold the list lock that popped `self`, so the
    /// node is guaranteed to remain alive until this `Release` store completes.
    #[inline]
    pub(crate) unsafe fn commit(self, next_state: u8) -> Option<Waker> {
        // SAFETY: `self.node` stays alive until this `Release` store publishes
        // that the list has finished touching it.
        let state = unsafe { node_state(self.node) };
        state.store(next_state, Ordering::Release);
        self.waker
    }
}

/// # Safety
///
/// The caller must hold the lock that owns `node`'s list, and `node` must be
/// alive and properly aligned.
#[inline]
unsafe fn node_inner<'a>(node: NonNull<WaitNode>) -> &'a mut WaitNodeInner {
    let raw = node.as_ptr();
    // SAFETY: caller guarantees `node` is alive and properly aligned; projecting
    // via `&raw const` avoids forming an intermediate reference to the whole `WaitNode`.
    let cell = unsafe { &raw const (*raw).inner };
    // SAFETY: caller holds the owning list's lock, giving exclusive mutable access.
    unsafe { &mut *UnsafeCell::raw_get(cell) }
}

/// # Safety
///
/// `node` must be alive and properly aligned.
#[inline]
unsafe fn node_state<'a>(node: NonNull<WaitNode>) -> &'a AtomicU8 {
    let raw = node.as_ptr();
    // SAFETY: caller guarantees `node` is alive and properly aligned; projecting
    // via `&raw const` avoids forming an intermediate reference to the whole `WaitNode`.
    let state = unsafe { &raw const (*raw).state };
    // SAFETY: `state` points to the live `AtomicU8` field of `node`.
    unsafe { &*state }
}
