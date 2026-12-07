//! Fixed-size physical-frame slab cache.
//!
//! This is the kernel-side fast path for one-frame allocations. The buddy
//! allocator remains the source of contiguous ranges; this cache keeps recently
//! freed single frames in a compact slab-style freelist and drains them back to
//! buddy storage when a larger allocation needs contiguity.
//!
//! The cache keeps one list per (processor, node): Linux's per-zone
//! `per_cpu_pages`. A processor's lists hold the frames it cached for
//! every node, and a frame always sits on the list of the node its memory
//! is on. A free of a node-1 frame on a node-0 processor pushes that
//! processor's node-1 list, so a foreign free never takes the remote
//! node's buddy lock and never re-labels the frame.
//!
//! # Concurrency contract
//!
//! - **On the owning processor:** pop and push ([`FrameSlabCache::allocate_on`],
//!   [`FrameSlabCache::deallocate_on`]). Callers name the executing
//!   processor; every list operation takes the list's own lock, so naming
//!   another processor is a placement mistake, never a race.
//! - **From any processor:** [`FrameSlabCache::drain`] takes each
//!   processor's list for one node briefly under its lock, and
//!   [`FrameSlabCache::cached_bytes`] reads the lists' counters without it.
//!   [`FrameSlabCache::drain_processor`] empties one processor's list
//!   for one node the same way; the offline step runs it on the
//!   departing processor for each of its lists.
//! - Each list's lock is an [`IrqSafeMutex`], which masks the local
//!   processor's interrupts while held, because interrupt handlers
//!   allocate. Drain callbacks run after the list is unlocked.
//! - Each processor's lists are one [`PerProcessor`] block: on a cache
//!   line of their own and in memory of the processor's node. A list's
//!   lock and counter are written by its owning processor, and by a
//!   drainer under the lock.

use core::ptr::NonNull;
use core::sync::atomic::{AtomicUsize, Ordering};

use helios_hal::cpu::ProcessorId;
use helios_hal::numa::NodeId;
use helios_hal::pmm::PhysFrame;

use super::IrqSafeMutex;
use super::locality::Locality;
use super::per_processor::{LocalSlice, NodeArenas, NodeMemory, PerProcessor};

/// A list retains at most this fraction of its node's frames, shared out
/// between the processors.
const SLAB_RETAIN_DIVISOR: usize = 64;

/// Maximum frames refilled from or spilled back to a node's buddy heap under a
/// single buddy lock acquisition (matching Linux's per-CPU pageset batching).
const SLAB_BATCH_FRAMES: usize = 32;

/// Consecutive empty-slab misses before switching from single-frame buddy
/// fallback to batched refill, avoiding over-caching on cold/tiny workloads.
const REFILL_BURST_THRESHOLD: u8 = 4;

struct FreeFrame {
    next: *mut FreeFrame,
}

/// An exclusively owned, intrusive singly-linked list of 4 KiB frames detached
/// from or prepared for a [`FrameList`].
pub(crate) struct DetachedFrameChain {
    head: *mut FreeFrame,
    tail: *mut FreeFrame,
    len: usize,
}

impl DetachedFrameChain {
    pub(crate) const fn empty() -> Self {
        Self {
            head: core::ptr::null_mut(),
            tail: core::ptr::null_mut(),
            len: 0,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Prepends an exclusively owned, page-aligned 4 KiB frame to the chain.
    ///
    /// # Safety
    ///
    /// `frame` must be an exclusively owned, live, page-aligned 4 KiB frame
    /// that is not aliased elsewhere.
    pub(crate) unsafe fn push(&mut self, frame: NonNull<u8>) {
        let mut node = frame.cast::<FreeFrame>();
        // SAFETY: caller guarantees `frame` is an exclusively owned 4 KiB frame.
        unsafe { node.as_mut().next = self.head };
        let ptr = node.as_ptr();
        if self.tail.is_null() {
            self.tail = ptr;
        }
        self.head = ptr;
        self.len += 1;
    }

    /// Consumes the chain, handing each frame to `release`.
    pub(crate) fn for_each(self, mut release: impl FnMut(NonNull<u8>)) {
        let mut current = self.head;
        while let Some(frame) = NonNull::new(current) {
            // SAFETY: every node in `DetachedFrameChain` is exclusively owned
            // and initialised with a `FreeFrame` header when pushed.
            current = unsafe { frame.as_ref().next };
            release(frame.cast());
        }
    }
}

struct FrameListState {
    head: *mut FreeFrame,
    consecutive_misses: u8,
}

/// One processor's cached frames of one node.
struct FrameList {
    state: IrqSafeMutex<FrameListState>,
    cached_frames: AtomicUsize,
}

/// One processor's lists, one per node, in memory of its own node.
struct FrameShard {
    /// Index: [`NodeId`].
    lists: LocalSlice<FrameList>,
}

pub(crate) struct FrameSlabCache {
    /// Index: [`ProcessorId`].
    shards: PerProcessor<FrameShard>,
}

// SAFETY: every cached frame on the freelist is owned exclusively by this
// list and access to `head` is serialised by `IrqSafeMutex`.
unsafe impl Send for FrameList {}
// SAFETY: `head` is guarded by `IrqSafeMutex` and `cached_frames` is atomic.
unsafe impl Sync for FrameList {}

impl FrameList {
    const fn new() -> Self {
        Self {
            state: IrqSafeMutex::new(FrameListState {
                head: core::ptr::null_mut(),
                consecutive_misses: 0,
            }),
            cached_frames: AtomicUsize::new(0),
        }
    }

    #[cfg(test)]
    fn allocate(&self) -> Option<NonNull<u8>> {
        self.allocate_observed(|| {})
    }

    #[cfg(test)]
    fn allocate_observed(&self, observe: impl FnOnce()) -> Option<NonNull<u8>> {
        self.state.with(|state| {
            let frame = NonNull::new(state.head)?;
            // SAFETY: every node in the freelist is an exclusively owned,
            // page-aligned frame initialised with a `FreeFrame` header when pushed.
            let next = unsafe { frame.as_ref().next };
            observe();
            state.head = next;
            let cached = self.cached_frames.load(Ordering::Relaxed);
            self.cached_frames.store(cached - 1, Ordering::Release);
            Some(frame.cast())
        })
    }

    /// Pops one cached frame or, on an empty list, returns the recommended
    /// buddy refill batch size (`1` before [`REFILL_BURST_THRESHOLD`], or up to
    /// [`SLAB_BATCH_FRAMES`] once a burst is detected).
    fn allocate_or_refill_hint(&self, capacity: usize) -> Result<NonNull<u8>, usize> {
        self.state.with(|state| {
            if let Some(frame) = NonNull::new(state.head) {
                // SAFETY: every node in the freelist is an exclusively owned,
                // page-aligned frame initialised with a `FreeFrame` header.
                let next = unsafe { frame.as_ref().next };
                state.head = next;
                let cached = self.cached_frames.load(Ordering::Relaxed);
                self.cached_frames.store(cached - 1, Ordering::Release);
                return Ok(frame.cast());
            }
            state.consecutive_misses = state.consecutive_misses.saturating_add(1);
            if state.consecutive_misses >= REFILL_BURST_THRESHOLD {
                Err(SLAB_BATCH_FRAMES.min(capacity / 2).max(1))
            } else {
                Err(1)
            }
        })
    }

    /// Splices as many frames from `chain` as fit within `capacity` onto this
    /// list in one lock acquisition, returning any excess frames.
    fn push_batch(&self, mut chain: DetachedFrameChain, capacity: usize) -> DetachedFrameChain {
        if chain.is_empty() {
            return chain;
        }
        self.state.with(|state| {
            let cached = self.cached_frames.load(Ordering::Relaxed);
            let room = capacity.saturating_sub(cached);
            if room == 0 {
                return chain;
            }
            if chain.len <= room {
                // O(1) whole-chain splice.
                let mut tail = NonNull::new(chain.tail).expect("non-empty chain has tail");
                // SAFETY: `tail` is exclusively owned by `chain` and the list lock is held.
                unsafe { tail.as_mut().next = state.head };
                state.head = chain.head;
                self.cached_frames
                    .store(cached + chain.len, Ordering::Release);
                return DetachedFrameChain::empty();
            }
            // Rare race: splice only `room` frames so `cached_frames <= capacity`.
            let mut split_tail = NonNull::new(chain.head).expect("non-empty chain has head");
            for _ in 1..room {
                // SAFETY: `room < chain.len`, so every step stays inside `chain`.
                let next = unsafe { split_tail.as_ref().next };
                split_tail = NonNull::new(next).expect("chain length matches nodes");
            }
            // SAFETY: `split_tail` is owned by `chain` and `room < chain.len`.
            let remainder_head = unsafe { split_tail.as_ref().next };
            // SAFETY: `split_tail` is owned by `chain` and the list lock is held.
            unsafe { split_tail.as_mut().next = state.head };
            state.head = chain.head;
            self.cached_frames.store(cached + room, Ordering::Release);
            chain.head = remainder_head;
            chain.len -= room;
            chain
        })
    }

    #[cfg(test)]
    fn deallocate(&self, frame: NonNull<u8>, capacity: usize) -> bool {
        self.state.with(|state| {
            state.consecutive_misses = 0;
            let cached = self.cached_frames.load(Ordering::Relaxed);
            if cached >= capacity {
                return false;
            }
            let mut frame = frame.cast::<FreeFrame>();
            // SAFETY: `frame` is a caller-owned, page-aligned 4 KiB frame not
            // aliased elsewhere, and the list lock is held.
            unsafe { frame.as_mut().next = state.head };
            state.head = frame.as_ptr();
            self.cached_frames.store(cached + 1, Ordering::Release);
            true
        })
    }

    /// Caches `frame` on this list, or — when the list is already at
    /// `capacity` — pushes `frame` and detaches a batch of up to
    /// [`SLAB_BATCH_FRAMES`] frames for bulk return to the buddy heap.
    fn deallocate_or_spill_batch(
        &self,
        frame: NonNull<u8>,
        capacity: usize,
    ) -> Option<DetachedFrameChain> {
        self.state.with(|state| {
            state.consecutive_misses = 0;
            let cached = self.cached_frames.load(Ordering::Relaxed);
            if cached < capacity {
                let mut frame = frame.cast::<FreeFrame>();
                // SAFETY: `frame` is a caller-owned, page-aligned 4 KiB frame
                // not aliased elsewhere, and the list lock is held.
                unsafe { frame.as_mut().next = state.head };
                state.head = frame.as_ptr();
                self.cached_frames.store(cached + 1, Ordering::Release);
                return None;
            }
            if capacity <= 1 {
                let mut chain = DetachedFrameChain::empty();
                // SAFETY: `frame` is caller-owned and page-aligned.
                unsafe { chain.push(frame) };
                return Some(chain);
            }
            let mut frame = frame.cast::<FreeFrame>();
            // SAFETY: `frame` is caller-owned, page-aligned, and list lock is held.
            unsafe { frame.as_mut().next = state.head };
            let head = frame.as_ptr();
            let total = cached + 1;
            let spill = SLAB_BATCH_FRAMES.min(capacity / 2).max(1).min(total);
            let mut tail = NonNull::new(head).expect("newly pushed frame is non-null");
            for _ in 1..spill {
                // SAFETY: `spill <= total`, so every node in the walk is live.
                let next = unsafe { tail.as_ref().next };
                tail = NonNull::new(next).expect("cached_frames matches freelist length");
            }
            // SAFETY: `tail` is a live node owned by this list.
            let remaining = unsafe { tail.as_ref().next };
            // SAFETY: `tail` is now the end of the detached chain.
            unsafe { tail.as_mut().next = core::ptr::null_mut() };
            state.head = remaining;
            self.cached_frames.store(total - spill, Ordering::Release);
            Some(DetachedFrameChain {
                head,
                tail: tail.as_ptr(),
                len: spill,
            })
        })
    }

    fn drain(&self, mut release: impl FnMut(NonNull<u8>)) {
        let mut head = self.state.with(|state| {
            state.consecutive_misses = 0;
            self.cached_frames.store(0, Ordering::Release);
            core::mem::replace(&mut state.head, core::ptr::null_mut())
        });
        while let Some(frame) = NonNull::new(head) {
            // SAFETY: the detached list chain is owned exclusively by this
            // drain pass and `frame` is read before being handed to `release`.
            head = unsafe { frame.as_ref().next };
            release(frame.cast());
        }
    }

    fn cached_frames(&self) -> usize {
        self.cached_frames.load(Ordering::Acquire)
    }
}

impl FrameSlabCache {
    /// One list per (processor, node) of the machine `locality`
    /// describes, each processor's lists carved from its own node's
    /// memory.
    pub(crate) fn new<Source: NodeMemory>(
        locality: &Locality,
        arenas: &NodeArenas,
        source: &Source,
    ) -> Self {
        let node_count = locality.node_count();
        Self {
            shards: PerProcessor::build(locality, arenas, source, |_, local| FrameShard {
                lists: local.carve_slice(node_count, |_| FrameList::new()),
            }),
        }
    }

    /// Pops `processor`'s cached frame of `node`.
    #[cfg(test)]
    pub(crate) fn allocate_on(&self, processor: ProcessorId, node: NodeId) -> Option<NonNull<u8>> {
        self.list(processor, node).allocate()
    }

    /// Pops `processor`'s cached frame of `node`, or returns the buddy refill
    /// batch size when the list is empty.
    pub(crate) fn allocate_or_refill_hint_on(
        &self,
        processor: ProcessorId,
        node: NodeId,
        node_total_frames: usize,
    ) -> Result<NonNull<u8>, usize> {
        self.list(processor, node)
            .allocate_or_refill_hint(self.list_capacity_frames(node_total_frames))
    }

    /// Splices a freshly refilled chain onto `processor`'s list for `node`,
    /// returning any excess that would exceed the list's retain share.
    pub(crate) fn push_batch_on(
        &self,
        processor: ProcessorId,
        node: NodeId,
        chain: DetachedFrameChain,
        node_total_frames: usize,
    ) -> DetachedFrameChain {
        self.list(processor, node)
            .push_batch(chain, self.list_capacity_frames(node_total_frames))
    }

    /// Caches `frame`, which lies on `node`, on `processor`'s list for
    /// that node, unless the list already holds its share of the node's
    /// `node_total_frames`. Answers whether the frame was taken.
    #[cfg(test)]
    pub(crate) fn deallocate_on(
        &self,
        processor: ProcessorId,
        node: NodeId,
        frame: NonNull<u8>,
        node_total_frames: usize,
    ) -> bool {
        self.list(processor, node)
            .deallocate(frame, self.list_capacity_frames(node_total_frames))
    }

    /// Caches `frame` on `processor`'s list for `node`, or detaches a bulk
    /// batch for return to the buddy heap when the list is full.
    pub(crate) fn deallocate_or_spill_batch_on(
        &self,
        processor: ProcessorId,
        node: NodeId,
        frame: NonNull<u8>,
        node_total_frames: usize,
    ) -> Option<DetachedFrameChain> {
        self.list(processor, node)
            .deallocate_or_spill_batch(frame, self.list_capacity_frames(node_total_frames))
    }

    /// Empties every processor's list for `node` into `release`.
    pub(crate) fn drain(&self, node: NodeId, mut release: impl FnMut(NonNull<u8>)) {
        for (_, shard) in self.shards.iter() {
            shard.list(node).drain(&mut release);
        }
    }

    /// Empties `processor`'s list for `node` alone into `release`, for a
    /// processor going offline: nothing pops that list while the
    /// processor is stopped, so its frames would sit out of every
    /// allocation that does not drain the node.
    pub(crate) fn drain_processor(
        &self,
        processor: ProcessorId,
        node: NodeId,
        release: impl FnMut(NonNull<u8>),
    ) {
        self.list(processor, node).drain(release);
    }

    /// Bytes of `node` cached across every processor.
    pub(crate) fn cached_bytes(&self, node: NodeId) -> usize {
        self.shards
            .iter()
            .map(|(_, shard)| shard.list(node).cached_frames())
            .sum::<usize>()
            * PhysFrame::SIZE
    }

    /// The node's retain share, divided between the processors that may
    /// each cache its frames.
    fn list_capacity_frames(&self, node_total_frames: usize) -> usize {
        node_total_frames
            .div_ceil(SLAB_RETAIN_DIVISOR)
            .div_ceil(self.shards.len())
            .max(1)
    }

    fn list(&self, processor: ProcessorId, node: NodeId) -> &FrameList {
        self.shards.get(processor).list(node)
    }
}

impl FrameShard {
    fn list(&self, node: NodeId) -> &FrameList {
        self.lists.get(node.index()).unwrap_or_else(|| {
            panic!(
                "node {} is outside the frame slab's {} nodes",
                node.index(),
                self.lists.len()
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use core::ptr::NonNull;

    use super::*;
    use crate::test_support::{HostNodeMemory, TestMachine};

    #[repr(align(4096))]
    struct AlignedFrames([u8; PhysFrame::SIZE * 2]);

    const NODE_0: NodeId = NodeId::FIRST;

    /// A cache for `processors` processors spread over `nodes` nodes.
    fn cache(processors: usize, nodes: usize) -> FrameSlabCache {
        let locality = TestMachine::round_robin(processors, nodes).locality();
        let arenas = NodeArenas::new(nodes);
        let memory = HostNodeMemory::new(nodes, 1 << 20);
        FrameSlabCache::new(locality, &arenas, &memory)
    }

    fn p(index: u16) -> ProcessorId {
        ProcessorId::new(index)
    }

    #[test]
    fn a_delayed_pop_cannot_publish_a_frame_owned_by_another_caller() {
        let mut backing = Box::new([
            AlignedFrames([0; PhysFrame::SIZE * 2]),
            AlignedFrames([0; PhysFrame::SIZE * 2]),
        ]);
        let cache = cache(1, 1);
        let total_frames = 3 * SLAB_RETAIN_DIVISOR;
        let base = backing.as_mut_ptr().cast::<u8>();
        for index in 0..3 {
            // SAFETY: `backing` contains 4 frames (`2 * 2`), so `index < 3` is in bounds.
            let ptr = unsafe { base.add(index * PhysFrame::SIZE) };
            let frame = NonNull::new(ptr).expect("backing frame");
            assert!(cache.deallocate_on(p(0), NODE_0, frame, total_frames));
        }
        std::thread::scope(|scope| {
            let (start_tx, start_rx) = std::sync::mpsc::channel();
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let cache_ref = &cache;
            let other = scope.spawn(move || {
                start_rx.recv().expect("start competing pops");
                let recycled = cache_ref
                    .allocate_on(p(0), NODE_0)
                    .expect("first competing frame");
                let held = cache_ref
                    .allocate_on(p(0), NODE_0)
                    .expect("second competing frame");
                assert!(cache_ref.deallocate_on(p(0), NODE_0, recycled, total_frames));
                done_tx.send(()).expect("competing pops finished");
                held.as_ptr() as usize
            });
            let claimed = cache
                .list(p(0), NODE_0)
                .allocate_observed(|| {
                    start_tx.send(()).expect("start competing pops");
                    match done_rx.recv_timeout(std::time::Duration::from_millis(100)) {
                        Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                        Err(error) => panic!("competing pops disconnected: {error}"),
                    }
                })
                .expect("delayed claim");
            let held = other.join().expect("competing thread");
            let next = cache.allocate_on(p(0), NODE_0).expect("remaining frame");
            assert_ne!(claimed.as_ptr() as usize, held);
            assert_ne!(
                next.as_ptr() as usize,
                held,
                "a live frame reappeared in the cache"
            );
            assert_ne!(claimed, next);
            assert_eq!(cache.cached_bytes(NODE_0), 0);
        });
    }

    #[test]
    fn concurrent_pops_and_drains_preserve_exclusive_frame_ownership() {
        let mut backing = Box::new(std::array::from_fn::<_, 4, _>(|_| {
            AlignedFrames([0; PhysFrame::SIZE * 2])
        }));
        let cache = cache(3, 1);
        let base = backing.as_mut_ptr().cast::<u8>();
        let base_address = base as usize;
        let owners = std::array::from_fn::<_, 8, _>(|_| core::sync::atomic::AtomicBool::new(false));
        let total_frames = owners.len() * SLAB_RETAIN_DIVISOR * 3;
        let return_frame = |frame: NonNull<u8>| {
            let index = (frame.as_ptr() as usize - base_address) / PhysFrame::SIZE;
            let accepted = cache.deallocate_on(p((index % 3) as u16), NODE_0, frame, total_frames);
            assert!(accepted, "every test frame fits within its list quota");
        };
        let use_frame = |frame: NonNull<u8>| {
            let index = (frame.as_ptr() as usize - base_address) / PhysFrame::SIZE;
            assert!(
                !owners[index].swap(true, Ordering::AcqRel),
                "frame has two owners"
            );
            // SAFETY: `owners[index]` guarantees exclusive access to this frame.
            unsafe { frame.as_ptr().write_bytes(index as u8, PhysFrame::SIZE) };
            std::thread::yield_now();
            // SAFETY: `owners[index]` guarantees exclusive access and all
            // `PhysFrame::SIZE` bytes were written above.
            let bytes = unsafe { core::slice::from_raw_parts(frame.as_ptr(), PhysFrame::SIZE) };
            assert!(bytes.iter().all(|&byte| byte == index as u8));
            owners[index].store(false, Ordering::Release);
            return_frame(frame);
        };
        for index in 0..owners.len() {
            // SAFETY: `backing` holds 4 * 2 = 8 frames and `index < 8`.
            let ptr = unsafe { base.add(index * PhysFrame::SIZE) };
            return_frame(NonNull::new(ptr).expect("frame"));
        }
        std::thread::scope(|scope| {
            for processor in 0..3 {
                let cache = &cache;
                let use_frame = &use_frame;
                scope.spawn(move || {
                    for _ in 0..250 {
                        if let Some(frame) = cache.allocate_on(p(processor), NODE_0) {
                            use_frame(frame);
                        }
                    }
                });
            }
            scope.spawn(|| {
                for _ in 0..250 {
                    cache.drain(NODE_0, use_frame);
                }
            });
        });
        let mut returned = Vec::new();
        cache.drain(NODE_0, |frame| returned.push(frame.as_ptr() as usize));
        assert_eq!(returned.len(), owners.len());
        returned.sort_unstable();
        returned.dedup();
        assert_eq!(returned.len(), owners.len());
        assert_eq!(cache.cached_bytes(NODE_0), 0);
        assert!(owners.iter().all(|owner| !owner.load(Ordering::Acquire)));
    }

    #[test]
    fn slab_reuses_single_frame() {
        let cache = cache(2, 1);
        let mut backing = Box::new(AlignedFrames([0; PhysFrame::SIZE * 2]));
        let ptr = NonNull::new(backing.0.as_mut_ptr()).expect("aligned frame pointer");

        assert!(cache.deallocate_on(p(1), NODE_0, ptr, 64));
        assert_eq!(cache.cached_bytes(NODE_0), PhysFrame::SIZE);
        assert_eq!(cache.allocate_on(p(1), NODE_0), Some(ptr));
        assert_eq!(cache.cached_bytes(NODE_0), 0);
    }

    #[test]
    fn slab_drains_cached_frames() {
        let cache = cache(2, 1);
        let mut backing = Box::new(AlignedFrames([0; PhysFrame::SIZE * 2]));
        let first = NonNull::new(backing.0.as_mut_ptr()).expect("first frame pointer");
        // SAFETY: `backing.0` spans `PhysFrame::SIZE * 2` bytes, so adding
        // `PhysFrame::SIZE` points to the second frame inside `backing`.
        let second_ptr = unsafe { backing.0.as_mut_ptr().add(PhysFrame::SIZE) };
        let second = NonNull::new(second_ptr).expect("second frame pointer");

        assert!(cache.deallocate_on(p(0), NODE_0, first, 128));
        assert!(cache.deallocate_on(p(1), NODE_0, second, 128));

        let mut drained = 0;
        cache.drain(NODE_0, |_| drained += 1);
        assert_eq!(drained, 2);
        assert_eq!(cache.cached_bytes(NODE_0), 0);
        assert_eq!(cache.allocate_on(p(0), NODE_0), None);
        assert_eq!(cache.allocate_on(p(1), NODE_0), None);
    }

    #[test]
    fn slab_drain_releases_after_unlocking_list() {
        let cache = cache(1, 1);
        let mut backing = Box::new(AlignedFrames([0; PhysFrame::SIZE * 2]));
        let first = NonNull::new(backing.0.as_mut_ptr()).expect("first frame pointer");
        // SAFETY: `backing.0` spans `PhysFrame::SIZE * 2` bytes, so adding
        // `PhysFrame::SIZE` points to the second frame inside `backing`.
        let second_ptr = unsafe { backing.0.as_mut_ptr().add(PhysFrame::SIZE) };
        let second = NonNull::new(second_ptr).expect("second frame pointer");

        assert!(cache.deallocate_on(p(0), NODE_0, first, 128));

        let mut drained = 0;
        cache.drain(NODE_0, |_| {
            drained += 1;
            assert!(cache.deallocate_on(p(0), NODE_0, second, 128));
        });

        assert_eq!(drained, 1);
        assert_eq!(cache.cached_bytes(NODE_0), PhysFrame::SIZE);
        assert_eq!(cache.allocate_on(p(0), NODE_0), Some(second));
    }

    #[test]
    fn slab_capacity_is_list_local() {
        let cache = cache(2, 1);
        let mut backing = Box::new(AlignedFrames([0; PhysFrame::SIZE * 2]));
        let first = NonNull::new(backing.0.as_mut_ptr()).expect("first frame pointer");
        // SAFETY: `backing.0` spans `PhysFrame::SIZE * 2` bytes, so adding
        // `PhysFrame::SIZE` points to the second frame inside `backing`.
        let second_ptr = unsafe { backing.0.as_mut_ptr().add(PhysFrame::SIZE) };
        let second = NonNull::new(second_ptr).expect("second frame pointer");

        // 128 frames give each of two processors one frame of room.
        assert!(cache.deallocate_on(p(0), NODE_0, first, 128));
        assert!(cache.deallocate_on(p(1), NODE_0, second, 128));
        assert_eq!(cache.cached_bytes(NODE_0), PhysFrame::SIZE * 2);
        assert_eq!(cache.allocate_on(p(0), NODE_0), Some(first));
        assert_eq!(cache.allocate_on(p(1), NODE_0), Some(second));
    }

    /// A frame of node 1 freed by a processor is cached on that
    /// processor's node-1 list: draining node 0 leaves it, popping node 0
    /// never hands it out, and draining node 1 returns it.
    #[test]
    fn a_frame_stays_on_the_list_of_its_own_node() {
        let node_1 = NodeId::new(1);
        let cache = cache(2, 2);
        let mut backing = Box::new(AlignedFrames([0; PhysFrame::SIZE * 2]));
        let frame = NonNull::new(backing.0.as_mut_ptr()).expect("aligned frame pointer");

        assert!(cache.deallocate_on(p(0), node_1, frame, 128));
        assert_eq!(cache.cached_bytes(NODE_0), 0);
        assert_eq!(cache.cached_bytes(node_1), PhysFrame::SIZE);
        assert_eq!(cache.allocate_on(p(0), NODE_0), None);

        cache.drain(NODE_0, |_| panic!("node 0's lists hold nothing"));
        let mut drained = Vec::new();
        cache.drain(node_1, |frame| drained.push(frame));
        assert_eq!(drained, [frame]);
        assert_eq!(cache.cached_bytes(node_1), 0);
    }

    /// Each list's share is its own node's frames spread over every
    /// processor; a node with few frames still lets each list hold one.
    #[test]
    fn a_list_holds_its_share_of_its_own_node() {
        let cache = cache(4, 2);
        assert_eq!(cache.list_capacity_frames(64 * 1024), 256);
        assert_eq!(cache.list_capacity_frames(64), 1);
    }

    #[test]
    fn burst_misses_trigger_batch_refill_hint_and_push_batch_respects_capacity() {
        let cache = cache(1, 1);
        // Capacity = 16 frames (`16 * 64 = 1024` node frames), so batch = `min(32, 16 / 2) = 8`.
        let total_frames = 16 * SLAB_RETAIN_DIVISOR;

        for _ in 1..REFILL_BURST_THRESHOLD {
            assert_eq!(
                cache.allocate_or_refill_hint_on(p(0), NODE_0, total_frames),
                Err(1),
                "cold misses below burst threshold stay single-frame"
            );
        }
        assert_eq!(
            cache.allocate_or_refill_hint_on(p(0), NODE_0, total_frames),
            Err(8),
            "sustained misses switch to batch refill bounded by capacity/2"
        );

        let mut backing = Box::new([
            AlignedFrames([0; PhysFrame::SIZE * 2]),
            AlignedFrames([0; PhysFrame::SIZE * 2]),
            AlignedFrames([0; PhysFrame::SIZE * 2]),
            AlignedFrames([0; PhysFrame::SIZE * 2]),
            AlignedFrames([0; PhysFrame::SIZE * 2]),
            AlignedFrames([0; PhysFrame::SIZE * 2]),
            AlignedFrames([0; PhysFrame::SIZE * 2]),
            AlignedFrames([0; PhysFrame::SIZE * 2]),
            AlignedFrames([0; PhysFrame::SIZE * 2]),
        ]);
        let base = backing.as_mut_ptr().cast::<u8>();
        let mut chain = DetachedFrameChain::empty();
        for index in 0..18 {
            // SAFETY: `backing` holds 18 aligned 4 KiB frames (`9 * 2`).
            let ptr = unsafe { base.add(index * PhysFrame::SIZE) };
            // SAFETY: each frame is uniquely owned inside `backing`.
            unsafe { chain.push(NonNull::new(ptr).expect("backing frame")) };
        }

        let overflow = cache.push_batch_on(p(0), NODE_0, chain, total_frames);
        assert_eq!(cache.cached_bytes(NODE_0), 16 * PhysFrame::SIZE);
        let mut overflow_count = 0;
        overflow.for_each(|_| overflow_count += 1);
        assert_eq!(overflow_count, 2);

        // Draining all 16 frames keeps the burst counter hot so the next miss
        // immediately asks for a batch refill without waiting 3 single misses.
        for _ in 0..16 {
            assert!(
                cache
                    .allocate_or_refill_hint_on(p(0), NODE_0, total_frames)
                    .is_ok()
            );
        }
        assert_eq!(
            cache.allocate_or_refill_hint_on(p(0), NODE_0, total_frames),
            Err(8)
        );
    }

    #[test]
    fn overflow_free_spills_batch_leaving_headroom_for_subsequent_frees() {
        let cache = cache(1, 1);
        // Capacity = 8 frames (`8 * 64 = 512`), spill batch = `min(32, 8 / 2) = 4`.
        let total_frames = 8 * SLAB_RETAIN_DIVISOR;
        let mut backing = Box::new([
            AlignedFrames([0; PhysFrame::SIZE * 2]),
            AlignedFrames([0; PhysFrame::SIZE * 2]),
            AlignedFrames([0; PhysFrame::SIZE * 2]),
            AlignedFrames([0; PhysFrame::SIZE * 2]),
            AlignedFrames([0; PhysFrame::SIZE * 2]),
            AlignedFrames([0; PhysFrame::SIZE * 2]),
        ]);
        let base = backing.as_mut_ptr().cast::<u8>();
        let frame_at = |index: usize| {
            // SAFETY: `backing` holds 12 aligned 4 KiB frames (`6 * 2`).
            let ptr = unsafe { base.add(index * PhysFrame::SIZE) };
            NonNull::new(ptr).expect("backing frame")
        };

        for index in 0..8 {
            assert!(
                cache
                    .deallocate_or_spill_batch_on(p(0), NODE_0, frame_at(index), total_frames)
                    .is_none()
            );
        }
        assert_eq!(cache.cached_bytes(NODE_0), 8 * PhysFrame::SIZE);

        // The 9th free overflows: pushes frame 8 and spills 4 frames back to
        // the buddy heap, leaving 5 cached frames (3 slots of headroom).
        let spilled = cache
            .deallocate_or_spill_batch_on(p(0), NODE_0, frame_at(8), total_frames)
            .expect("full slab must spill a batch");
        let mut spilled_count = 0;
        spilled.for_each(|_| spilled_count += 1);
        assert_eq!(spilled_count, 4);
        assert_eq!(cache.cached_bytes(NODE_0), 5 * PhysFrame::SIZE);

        // The next 3 frees land directly in the slab without spilling.
        for index in 9..12 {
            assert!(
                cache
                    .deallocate_or_spill_batch_on(p(0), NODE_0, frame_at(index), total_frames)
                    .is_none()
            );
        }
        assert_eq!(cache.cached_bytes(NODE_0), 8 * PhysFrame::SIZE);
    }
}
