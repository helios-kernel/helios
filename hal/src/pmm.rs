//! Physical-frame allocator contract.
//!
//! Backends own physical memory; the kernel borrows frames through this
//! trait. The allocator hands out 4 KiB frames (and contiguous runs of
//! them) backed by some pool the backend wired up at boot — typically the
//! buddy heap built from the regions the backend primed the kernel with.
//!
//! # SMP contract
//!
//! All methods take `&self` and are safe to call from any processor at
//! any time. Implementations are expected to use per-CPU caches that feed
//! from each node's own free lists so the steady-state path is lock-free;
//! locked contention happens only on cache refill or drain. A frame
//! belongs to the node whose memory it lies in: a free returns it to that
//! node, whichever processor calls.
//!
//! Frames are stable: the allocator does not relocate them behind the
//! caller's back. Coalescing of the *free* portion of the pool may happen
//! between calls.
//!
//! # Addressing
//!
//! A frame is named by its index in the kernel's direct map of physical
//! memory, which is what a backend hands the allocator when it publishes
//! a memory region. On a backend whose direct map sits at a non-zero
//! offset the translation to a bus address happens where every other
//! buffer's does — at the device boundary — so the allocator, its
//! callers, and the page-table layer all speak one address space.

use core::future::Future;

use thiserror::Error;

use crate::numa::NodeId;

/// A single 4 KiB physical frame, identified by its frame number.
///
/// Frame number = physical address / [`PhysFrame::SIZE`]. Construction
/// from a raw physical address uses [`PhysFrame::from_phys_addr`], which
/// asserts page alignment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PhysFrame(usize);

impl PhysFrame {
    /// Frame size in bytes. Helios is 4 KiB everywhere; huge pages are
    /// a separate concern handled at the page-table layer (see
    /// [`crate::vmm`]).
    pub const SIZE: usize = 4096;

    pub const fn from_index(index: usize) -> Self {
        Self(index)
    }

    pub const fn from_phys_addr(addr: usize) -> Self {
        assert!(
            addr.is_multiple_of(Self::SIZE),
            "physical address must be page-aligned"
        );
        Self(addr / Self::SIZE)
    }

    pub const fn index(self) -> usize {
        self.0
    }

    pub const fn phys_addr(self) -> usize {
        self.0 * Self::SIZE
    }

    pub const fn next(self) -> Self {
        Self(self.0 + 1)
    }
}

/// A contiguous run of physical frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhysFrameRange {
    pub start: PhysFrame,
    pub frame_count: usize,
}

impl PhysFrameRange {
    pub const fn single(frame: PhysFrame) -> Self {
        Self {
            start: frame,
            frame_count: 1,
        }
    }

    pub const fn from_phys_addr(start: usize, byte_len: usize) -> Self {
        assert!(
            byte_len.is_multiple_of(PhysFrame::SIZE),
            "physical range length must be a frame multiple"
        );
        Self {
            start: PhysFrame::from_phys_addr(start),
            frame_count: byte_len / PhysFrame::SIZE,
        }
    }

    pub const fn byte_size(self) -> usize {
        self.frame_count * PhysFrame::SIZE
    }

    pub const fn is_empty(self) -> bool {
        self.frame_count == 0
    }
}

/// Failures from [`PhysFrameAllocator::allocate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum FrameAllocError {
    #[error("requested {requested} frames but pool has only {available} free")]
    OutOfFrames { requested: usize, available: usize },
    #[error("requested {requested} contiguous frames; largest free run is {largest}")]
    Fragmented { requested: usize, largest: usize },
}

/// Snapshot of frame-pool utilisation for diagnostics and pressure
/// monitoring. The numbers are an instantaneous read; concurrent
/// allocations may have changed them by the time the caller acts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameAllocStats {
    pub total_frames: usize,
    pub allocated_frames: usize,
    /// Largest contiguous free run, in frames. Used by the kernel
    /// pressure monitor to decide when to invoke compaction.
    pub largest_free_run: usize,
    /// Free frames marked *reported*: shown to a free-page consumer
    /// through [`PhysFrameAllocator::free_runs`], or returned through
    /// [`PhysFrameAllocator::deallocate_reported`]. They are still the
    /// guest's to allocate; their contents are not.
    pub reported_frames: usize,
}

impl FrameAllocStats {
    pub const fn free_frames(self) -> usize {
        self.total_frames.saturating_sub(self.allocated_frames)
    }

    /// Fragmentation ratio in `[0, 1]` — `1.0` means the largest free
    /// run equals total free; `0.0` means no contiguous run at all.
    pub fn contiguity(self) -> f32 {
        let free = self.free_frames();
        if free == 0 {
            return 1.0;
        }
        (self.largest_free_run as f32) / (free as f32)
    }
}

/// Physical-frame allocator. See module docs for the SMP contract.
pub trait PhysFrameAllocator: Send + Sync + 'static {
    /// Nodes the allocator pools memory for, as [`NumaTopology`] named
    /// them: every [`NodeId`] below this is valid for the methods below.
    ///
    /// [`NumaTopology`]: crate::numa::NumaTopology
    fn node_count(&self) -> usize;

    /// Allocate `count` contiguous frames from `node` and from no other
    /// node.
    ///
    /// When `zero_first_use` is `true`, the implementation guarantees the
    /// frames contain only zero bytes when this call returns. When
    /// `false`, the caller opts out of zeroing — even for frames marked
    /// *reported* — so callers that overwrite every byte or hand the
    /// frames directly to the host (balloon inflation) do not write to
    /// discarded pages. In both cases any *reported* marks on the
    /// allocated frames are cleared because the pool no longer owns them.
    fn allocate(
        &self,
        node: NodeId,
        count: usize,
        zero_first_use: bool,
    ) -> Result<PhysFrameRange, FrameAllocError>;

    /// Shows contiguous runs of `node`'s currently free memory to
    /// `visit`.
    ///
    /// This is the free-page reporting primitive: a consumer that wants
    /// to know which memory the guest has no use for — a virtio balloon
    /// telling its host, a hypervisor migration hint — needs runs it can
    /// name, and needs them to stay free while it names them. Each run
    /// is reserved before `visit` sees it and released afterwards, so no
    /// other allocation can be handed the same memory mid-report.
    ///
    /// Only runs of at least `min_frames` contiguous frames are visited,
    /// and at most `max_runs` of them; an implementation may visit
    /// fewer, and visits none at all when the pool has no run that
    /// large. Returns how many runs `visit` was called with.
    ///
    /// Every visited run is marked *reported*, which is what makes a
    /// later user-memory allocation (or [`PhysFrameAllocator::allocate`]
    /// with `zero_first_use = true`) zero the memory.
    ///
    /// The visit is a future because the consumer that matters is a
    /// device: telling a host about a run means putting it on a
    /// virtqueue and waiting for the host to take it. The run stays
    /// reserved across that await, which is the whole point — a run
    /// released back into the pool while the host is still discarding
    /// it would be handed to someone whose writes then vanish.
    fn free_runs<Visit, Visited>(
        &self,
        node: NodeId,
        min_frames: usize,
        max_runs: usize,
        visit: Visit,
    ) -> impl Future<Output = usize> + Send
    where
        Visit: FnMut(PhysFrameRange) -> Visited + Send,
        Visited: Future<Output = ()> + Send;

    /// Like [`PhysFrameAllocator::free_runs`], but skips calling `visit` on
    /// runs whose frames are already marked reported.
    ///
    /// Already-reported runs are still held out of the allocator for the
    /// duration of the pass so the scan walks past them to reach unreported
    /// runs deeper in the free lists, returning `0` without calling `visit`
    /// once every reachable free run is already reported.
    fn unreported_free_runs<Visit, Visited>(
        &self,
        node: NodeId,
        min_frames: usize,
        max_runs: usize,
        visit: Visit,
    ) -> impl Future<Output = usize> + Send
    where
        Visit: FnMut(PhysFrameRange) -> Visited + Send,
        Visited: Future<Output = ()> + Send;

    /// Return frames to the node they came from, whichever processor
    /// calls.
    ///
    /// # Safety
    ///
    /// - `range` must either be empty or have been allocated as a single run
    ///   from this allocator and not previously returned.
    /// - No live mapping or reference may access any frame in `range`:
    ///   page-table entries must already be cleared and any required TLB
    ///   shootdown must have completed. Returning a still-mapped or
    ///   still-referenced frame is a use-after-free.
    unsafe fn deallocate(&self, range: PhysFrameRange);

    /// Return frames to the node they came from already marked
    /// *reported*.
    ///
    /// [`PhysFrameAllocator::deallocate`] returns frames whose contents
    /// are still what the guest wrote. This returns frames whose contents
    /// the guest can no longer vouch for, because something outside it
    /// held them and was entitled to discard them — a host that took
    /// them through a memory balloon and then returned or forgot them.
    /// They carry the same mark as a run [`PhysFrameAllocator::free_runs`]
    /// visited: a later user-memory allocation (or
    /// [`PhysFrameAllocator::allocate`] with `zero_first_use = true`)
    /// zeroes them, and until then they count in
    /// [`FrameAllocStats::reported_frames`].
    ///
    /// Concurrency: callable from any processor, like every method here.
    /// The mark is set while the caller still owns the frames and before
    /// they reach a free list, so no allocation on another processor can
    /// be handed one of them unmarked.
    ///
    /// # Safety
    ///
    /// Same preconditions as [`PhysFrameAllocator::deallocate`]: `range`
    /// must either be empty or have been allocated as a single run from
    /// this allocator, not previously returned, and have no live mapping
    /// or reference remaining.
    unsafe fn deallocate_reported(&self, range: PhysFrameRange);

    fn stats(&self, node: NodeId) -> FrameAllocStats;
}
