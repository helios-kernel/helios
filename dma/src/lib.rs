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
//! A lock-free, out-of-band DMA page and fragment allocator over the memory one
//! device reaches.
//!
//! A [`DmaArena`] is kernel memory made of **chunks**: naturally aligned
//! blocks lent by a [`ChunkSource`], each already reachable by the device
//! at a known address. Pages are handed out from an atomic bitmap that
//! lives beside the chunk, on the kernel heap, and never inside it.
//!
//! # Why the metadata is out of band
//!
//! A device can write any page its domain maps, at any time, freed pages
//! included. A free list threaded through freed pages would let a faulty
//! device model redirect the allocator. Everything the allocator reads to
//! decide anything (the bitmaps, the state words, the chunk map) is on
//! the kernel heap, so a device that scribbles on its own free pages
//! corrupts bytes the next [`DmaArena::allocate`] zeroes anyway.
//!
//! # Concurrency contract
//!
//! | Operation | Runs | Synchronisation |
//! |---|---|---|
//! | allocate, one bitmap word or fewer (up to 64 pages) | task context, any processor | Lock-free: a read-only bitmap pre-check, a CAS on the chunk's state word to enter, then a CAS on one bitmap word. [`DmaArena::allocate_overwritten`] is the same without the zeroing pass over the run. |
//! | allocate, a run spanning bitmap words | task context, any processor | The arena's `runs` spin lock, which only these allocations take, so two of them cannot livelock. The bits are still claimed by CAS, so a concurrent single-word claim or a free composes without it. No interrupt handler reaches the lock. |
//! | free (the drop of an [`ArenaBuffer`]) | any processor, task context or interrupt handler | No lock. Atomics of the buffer's own chunk (recording an in-flight finish in the state word's upper bits so a concurrent [`DmaArena`] drop drains before reclaiming headers/waiters), then a `SeqCst` fence and a relaxed load of the arena's `starved` flag. Only while an allocator is starved, one `swap` of that flag, and its winner raises the space signal: one IRQ-safe broadcast per starvation episode. |
//! | [`DmaArena::want_space`] | task context, any processor | Wait-free: samples the space signal, stores `starved`, `SeqCst` fence. |
//! | [`DmaArena::space_changed`], [`DmaArena::space_mark`], [`DmaArena::short_of_space`] | task context, any processor | Lock-free: an acquire load, and for `space_changed` a park on the space signal. |
//! | [`DmaArena::device_range`] | task context, any processor | Lock-free: two Acquire loads, the chunk map's root and one leaf entry. |
//! | growth inside an allocation | the allocating task, any processor | `grow.try_lock()`: when another task holds it the allocation answers [`DmaError::Replenishing`]. Under the guard: the source's lend (the pool's IRQ-safe lock), [`ChunkDomain::map`] (no arena lock), and publication by Release stores. No await is held. |
//! | [`DmaArena::reserve`] | task context | The arena's `grow` async mutex, which is the only writer of the chunk map and of the chunk headers. |
//! | [`DmaArena::retire_empty`] | the maintenance task | `grow.lock().await`; a `swap` of each empty-set word (AcqRel); a CAS of the chunk's state word (Acquire); the chunk map store (Release); [`ChunkDomain::unmap`]; the source's take-back (the pool's IRQ-safe lock). No await inside the guard. |
//! | release of `grow` | whoever held it | The gated wake: the lock is released, then a `SeqCst` fence, a relaxed load of `starved`, and the `swap` winner raises the space signal. An allocation whose own lend the source refused releases without it: the wake would only reach that allocator, whose own `want_space` set the flag, and consume the flag it is about to park on. |
//! | fragment allocation (an allocation of a request class under one page) | task context, the executing processor's row | One CAS on that processor's row (`frags`), which only that processor's tasks and the detach write, so it is uncontended except against a detach. A new run is claimed like any run of pages, then installed over the row by an `AcqRel` CAS. |
//! | fragment free (the drop of an [`ArenaBuffer`] that is a fragment) | any processor, task context or interrupt handler | No lock. One `fetch_sub(1, AcqRel)` of its run's count in the chunk header; the subtraction that reaches zero frees the run's pages as a page free does (bitmap, state word, the gated wake). Wait-free. |
//! | detach of an idle run (first step of [`DmaArena::retire_empty`]) | the maintenance task, under `grow` | A load of the row (Acquire), a load of the run's count (Acquire), a CAS of the row to empty (Acquire), then `fetch_sub(unspent, AcqRel)` of the count. |
//! | a refused lend inside an allocation | the allocating task | A Release `fetch_or` of the class's bit in `refused`, then the growth policy's kick ([`ChunkGrowth::refused`], one interrupt-safe signal for [`Elastic`]). |
//! | [`DmaArenas::grow_refused`] | the maintenance task | [`ChunkSource::want_chunk`] first (arm), then for each arena that has a bit set: `grow.lock().await`, an AcqRel `swap` of `refused`, one growth per set class. The pass samples the demand signal ([`DmaArenas::demand_mark`]) before it reads the bits. |
//!
//! No interrupt handler allocates: every handler that touches DMA memory
//! only frees it. A buffer holds a pointer to its chunk header and nothing
//! else of the arena, so its drop cannot reach a lock. The header holds a
//! pointer to the arena's [`SpaceWaiters`], which is all the drop reaches
//! beyond its own chunk.
//!
//! # Growth and retirement
//!
//! A [`ChunkGrowth`] policy says which classes an allocation that finds no
//! room grows by lending a chunk ([`Elastic`] grows all of them, [`Fixed`]
//! only [`ChunkClass::Resident`]). A chunk is published in this order: the
//! domain maps it, its header is written, its chunk map entry is stored
//! (Release), and its state word is updated (Release) with the class and a
//! count of zero, which is what lets the first allocator enter it. A chunk
//! with no page in use is noted in the empty set by the free that emptied
//! it; [`DmaArena::retire_empty`], which only an [`Elastic`] arena has,
//! turns a noted chunk into a retired one by a CAS of its state word from
//! "this class, no pages" to `RETIRING`, then removes its map entry, unmaps
//! it and gives it back to the source. The CAS and [`Chunk::enter`] are on
//! the same word, so exactly one of an allocator and a retirement wins a
//! chunk. The header of a retired chunk is reused by a later publication
//! and its class is part of the state word, so an allocator that read the
//! chunk before it was reused for another class fails its CAS.
//!
//! # Fragments
//!
//! An allocation of a request class ([`ChunkClass::Read`] or
//! [`ChunkClass::ReadWrite`]) under one page, aligned to at most a page,
//! is a **fragment**: it is carved from a **run** of [`FRAGMENT_RUN_PAGES`]
//! pages that the executing processor caches in its row of `frags`, one row
//! per class. The row is one word packing the run (chunk slot and run
//! index), the byte offset the next fragment starts after, and the bias the
//! row still holds (see [`RunRow`]); a carve is one CAS of that word. A run
//! is claimed from the chunks like a run of pages, so it is a run of pages
//! for the bitmap, the state word and the retirement CAS, and a chunk that
//! caches a run is in use. A page or more takes the page path and never
//! touches a row. So does an allocation under a page when its row needs a
//! new run and no chunk has one free whole: it takes a free page, and the
//! arena grows for a run only when no page is free either. A fragment is
//! zeroed by [`DmaArena::allocate`] for its length only.
//!
//! Each run has a count in its chunk header, out of band like the bitmap
//! (see [`Chunk`]'s `fragment_refs`). Whoever drops the count to zero frees
//! the run's pages. [`DmaArena::retire_empty`] first detaches the rows
//! whose run has no outstanding fragment, because a cached run would
//! otherwise pin its chunk for as long as its processor stays idle.
//!
//! # Waiting for space
//!
//! A caller refused with [`DmaError::Exhausted`] calls
//! [`DmaArena::want_space`], allocates once more, and only if that is
//! refused too parks on [`DmaArena::space_changed`] with the mark
//! `want_space` returned. The protocol is Linux's `SOCK_NOSPACE` one: the
//! waiter samples the signal, stores `starved`, fences, then tests; a free
//! updates the bitmap, fences, then loads `starved`. Either the free sees
//! `starved` and signals past the waiter's mark, or the waiter's fence
//! comes after the free's bitmap update and its second allocation finds the
//! page. A free with nobody starved raises nothing.
//!
//! # Cache lines
//!
//! The [`SpaceWaiters`] line is written by a refused allocator (`starved`,
//! through `want_space`) and by whichever freeing processor wins the
//! `swap` that clears it (`starved` and the signal's generation). A free
//! with nobody starved only reads it.
//!
//! Each chunk's state word sits on its own line. It is written by the
//! processors that allocate from the chunk (usually one, through its hint)
//! and by whichever processor frees into it. Each processor's allocation
//! hints sit on a line of their own and are written only by tasks running
//! on that processor. So are its fragment rows, one padded block for both
//! classes: a row is written by the tasks running on its processor (a
//! carve, a new run), by the maintenance task's detach, and by the arena's
//! drop. A run's count is written by the processor that starts the run, by
//! whichever processor drops one of its fragments, and by the detach; the
//! counts of one chunk share lines, because they are out of band and
//! neighbouring runs are rarely dropped at the same time. The published
//! chunk count and the growth counters share one line and are written only
//! under `grow`, by whichever task holds it. A chunk map leaf is written
//! only under `grow` too, and read by every processor that resolves an
//! address.

extern crate alloc;
#[cfg(test)]
extern crate std;

mod sync_prim;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::alloc::Layout;
use core::fmt;
use core::future::Future;
use core::mem::ManuallyDrop;
use core::ops::{Deref, DerefMut, Range};
use core::ptr::{self, NonNull};

use crossbeam_utils::CachePadded;
use helios_hal::cpu::current_processor;
pub use helios_hal::dma::DmaError;
use helios_hal::dma::{
    DeviceAddress, DmaAddressing, DmaBuffer, DmaForeignMapping, DmaMemory, DmaSpaceMark,
};
use helios_hal::iommu::{DmaAccess, PhysicalRange};
use helios_hal::pmm::PhysFrame;
use helios_sync::{Mutex, MutexGuard, ProgressMark, ProgressSignal};

use crate::sync_prim::{
    Arc, AtomicBool, AtomicPtr, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering, SpinMutex,
    atomic_ptr_get_mut, atomic_usize_get_mut, fence, spin_loop_hint,
};

/// Bytes in one page of an arena.
const PAGE_BYTES: usize = PhysFrame::SIZE;

/// Pages one bitmap word describes.
const WORD_PAGES: usize = u64::BITS as usize;

/// Chunk headers in the first segment of the chunk table. Each later
/// segment holds twice as many as the one before.
#[cfg(not(loom))]
const FIRST_SEGMENT_CHUNKS: usize = 8;
#[cfg(loom)]
const FIRST_SEGMENT_CHUNKS: usize = 2;

/// Segments in the chunk table, so an arena holds at most
/// `FIRST_SEGMENT_CHUNKS * (2^SEGMENT_COUNT - 1)` chunks.
#[cfg(not(loom))]
const SEGMENT_COUNT: usize = 16;
#[cfg(loom)]
const SEGMENT_COUNT: usize = 4;

const MAX_CHUNKS: usize = FIRST_SEGMENT_CHUNKS * ((1 << SEGMENT_COUNT) - 1);

/// Chunks one leaf of the chunk map describes.
#[cfg(not(loom))]
const LEAF_CHUNKS: usize = 512;
#[cfg(loom)]
const LEAF_CHUNKS: usize = 4;

/// The pages in use in a chunk's state word.
const COUNT_MASK: u64 = u32::MAX as u64;

/// The chunk is being retired: it is empty and nothing may enter it.
const RETIRING: u64 = 1 << 33;

/// Where the chunk's [`ChunkClass`] index sits in its state word.
const CLASS_SHIFT: u32 = 34;

/// The class bits of a chunk's state word.
const CLASS_MASK: u64 = 0b11 << CLASS_SHIFT;

/// In-flight buffer drops that have decremented `count` and are still
/// finishing `note_empty` / `wake_starved`.
///
/// Stored in the upper 28 bits of `Chunk::state` so [`DmaArena::drop`] can
/// wait for every concurrent [`ArenaBuffer::drop`] to stop referencing the
/// chunk's empty-set word and [`SpaceWaiters`] before freeing them.
const FINISHING_SHIFT: u32 = 36;
const FINISHING_ONE: u64 = 1 << FINISHING_SHIFT;
const FINISHING_MASK: u64 = !((1 << FINISHING_SHIFT) - 1);

/// Pages in one fragment run: 32 KiB, Linux's `PAGE_FRAG_CACHE_MAX_SIZE`.
/// A chunk smaller than this has one run of the whole chunk.
const FRAGMENT_RUN_PAGES: usize = 8;

/// Bytes in a run of [`FRAGMENT_RUN_PAGES`] pages, the longest a run is.
const FRAGMENT_RUN_BYTES: usize = FRAGMENT_RUN_PAGES * PAGE_BYTES;

/// The count a run starts with, and so the bias its row holds: more than
/// the most fragments a run can carve. Each fragment spends one unit; the
/// units still held are the row's, and are given up when the row lets go
/// of the run.
const BIAS: u32 = 1 << 16;

// A fragment is at least a byte, so a run carves at most
// `FRAGMENT_RUN_BYTES` of them, and a row never spends its last unit: it
// always holds at least one, and a live row is never the empty word.
const _: () = assert!((FRAGMENT_RUN_BYTES as u64) < BIAS as u64);

/// Bits of a row for the bias still held: `BIAS` itself must be
/// representable.
const HELD_BITS: u32 = BIAS.ilog2() + 1;

/// Bits of a row for the byte offset inside the run: the offset after the
/// last carve is `FRAGMENT_RUN_BYTES`, which must be representable.
const OFFSET_BITS: u32 = FRAGMENT_RUN_BYTES.ilog2() + 1;

/// Bits of a row for the chunk slot: slots are below [`MAX_CHUNKS`].
const SLOT_BITS: u32 = (MAX_CHUNKS - 1).ilog2() + 1;

/// Bits of a row for the run index: what is left of the word. It bounds a
/// chunk to [`MAX_RUNS_PER_CHUNK`] runs, 128 MiB of 32 KiB runs.
const RUN_BITS: u32 = u64::BITS - HELD_BITS - OFFSET_BITS - SLOT_BITS;

/// Runs a chunk may have, which a row's run index can name.
const MAX_RUNS_PER_CHUNK: usize = 1 << RUN_BITS;

const OFFSET_SHIFT: u32 = HELD_BITS;
const RUN_SHIFT: u32 = OFFSET_SHIFT + OFFSET_BITS;
const SLOT_SHIFT: u32 = RUN_SHIFT + RUN_BITS;

/// Request classes that cache fragments: [`ChunkClass::Read`] and
/// [`ChunkClass::ReadWrite`].
const FRAGMENT_CLASSES: usize = 2;

/// A block of memory lent to an arena, preserving the pointer provenance of
/// the backing allocation.
///
/// `as_ptr` is the kernel pointer to the first byte, and `start` is its
/// address: the key the arena's chunk map is indexed by. It is not necessarily
/// the block's physical address, because a backend may reach RAM through an
/// offset map; the [`ChunkDomain`] turns it into whatever address its device
/// needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LentChunk {
    ptr: NonNull<u8>,
    bytes: usize,
}

// SAFETY: `LentChunk` is an opaque address/provenance descriptor for a lent
// block. Dereferencing it is confined to the owning `DmaArena`, which enforces
// exclusive CPU ownership of every handed-out page or fragment.
unsafe impl Send for LentChunk {}
// SAFETY: Sharing a `LentChunk` value exposes only its address, provenance,
// and byte length; callers cannot safely dereference it.
unsafe impl Sync for LentChunk {}

impl LentChunk {
    /// Wraps a base pointer and byte length describing a lent chunk.
    pub const fn new(ptr: NonNull<u8>, bytes: usize) -> Self {
        Self { ptr, bytes }
    }

    /// The provenance-carrying base pointer to the chunk's first byte.
    pub const fn as_ptr(&self) -> NonNull<u8> {
        self.ptr
    }

    /// The kernel address of the chunk's first byte, without exposing
    /// provenance.
    pub fn start(&self) -> usize {
        self.ptr.addr().get()
    }

    /// The length of the chunk in bytes.
    pub const fn bytes(&self) -> usize {
        self.bytes
    }
}

/// Where an arena's chunks come from and go back to.
///
/// # Safety
///
/// Implementors uphold the backing-memory invariants [`DmaArena`] relies on to
/// hand out safe [`ArenaBuffer`] byte slices:
///
/// - Every `Some(chunk)` returned by [`ChunkSource::lend`] must satisfy
///   `chunk.bytes() == bytes`, have `chunk.start()` aligned to `bytes`, and
///   lie within [`ChunkSource::span`].
/// - `chunk.as_ptr()` must have valid read/write provenance covering all
///   `chunk.bytes()` contiguous bytes, all of which must be initialized.
/// - While lent (until passed back to [`ChunkSource::take_back`]), the source
///   must grant the arena exclusive CPU access to those bytes: it must not
///   re-lend any overlapping region, free the backing memory, or form Rust
///   references aliasing the lent bytes.
/// - [`ChunkSource::take_back`] must not invalidate any other currently lent
///   chunk.
pub unsafe trait ChunkSource: Send + Sync + 'static {
    /// One block of `bytes`, aligned to `bytes` (a power of two).
    fn lend(&self, bytes: usize) -> Option<LentChunk>;

    /// Gives a chunk back. Its pages are free and no domain maps it.
    fn take_back(&self, chunk: LentChunk);

    /// The kernel addresses every chunk this source lends lies in.
    ///
    /// Fixed for the life of the source: an arena sizes its chunk map from
    /// it.
    fn span(&self) -> Range<usize>;

    /// After a refused lend: marks the source wanted, and samples its
    /// return signal.
    ///
    /// The caller lends once more before it parks on
    /// [`ChunkSource::chunk_returned`] with the mark (arm, then test, then
    /// park). The source raises the signal for the next chunk to come back
    /// after the mark, whichever of its borrowers gave it back.
    fn want_chunk(&self) -> ProgressMark;

    /// Resolves once memory came back to the source after `mark`.
    ///
    /// Resolving says a lend is worth asking for again, not that it will
    /// succeed.
    fn chunk_returned(&self, mark: ProgressMark) -> impl Future<Output = ()> + Send + '_;
}

/// How one device reaches a chunk.
///
/// Called only by the holder of an arena's `grow` guard, so a domain's
/// calls for one arena never overlap.
pub trait ChunkDomain: Send + Sync + 'static {
    /// A guard that keeps a caller-owned physical range mapped for this
    /// device until dropped.
    type ForeignMapping: DmaForeignMapping;

    /// The device address of `chunk`'s first byte, which is page aligned,
    /// reachable with `access` rights.
    ///
    /// Called before the chunk is published; a refusal gives the chunk
    /// back to its source.
    fn map(&self, chunk: LentChunk, access: DmaAccess) -> Result<DeviceAddress, DmaError>;

    /// The device stops reaching `chunk`, which `device` addressed.
    ///
    /// Called after the chunk's map entry left the chunk map and before
    /// the chunk goes back to the source. A refusal leaves the chunk with
    /// the arena for good, because the device may still reach it.
    fn unmap(&self, chunk: LentChunk, device: DeviceAddress) -> Result<(), DmaError>;

    /// Maps `range` — physical memory this arena did not allocate — into the
    /// device's address space with `access` rights, returning a guard that
    /// keeps the mapping alive until dropped.
    fn map_foreign(
        &self,
        range: PhysicalRange,
        access: DmaAccess,
    ) -> Result<Self::ForeignMapping, DmaError>;

    /// The guest physical address of `bytes`, independent of any IOMMU
    /// translation.
    fn physical_address(&self, bytes: &[u8]) -> Result<u64, DmaError>;

    /// What kind of address this domain hands out.
    fn addressing(&self) -> DmaAddressing;
}

/// Which allocations an arena answers by lending a chunk.
pub trait ChunkGrowth: Send + Sync + 'static {
    /// Whether an allocation of `class` that finds no room lends a chunk.
    fn grows(&self, class: ChunkClass) -> bool;

    /// The source refused a lend that an allocation asked for: wake
    /// whoever retries growth.
    ///
    /// Called by the allocating task after it set the arena's `refused`
    /// bit. Wait-free and interrupt-safe.
    fn refused(&self);
}

/// What wakes the maintenance pass when an allocation was refused a
/// chunk. One per [`DmaArenas`], shared by its arenas.
pub struct GrowthDemand {
    /// Raised by an allocator after it set its arena's `refused` bit.
    kick: ProgressSignal,
}

impl GrowthDemand {
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            kick: ProgressSignal::new(),
        }
    }

    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            kick: ProgressSignal::new(),
        }
    }
}

impl Default for GrowthDemand {
    fn default() -> Self {
        Self::new()
    }
}

/// Grows every class. The maintenance pass retires its empty chunks and
/// retries the growth a refusal left undone.
///
/// For the network, host-share and control devices.
#[derive(Clone)]
pub struct Elastic(Arc<GrowthDemand>);

impl Elastic {
    pub fn new(demand: Arc<GrowthDemand>) -> Self {
        Self(demand)
    }
}

impl ChunkGrowth for Elastic {
    fn grows(&self, _class: ChunkClass) -> bool {
        true
    }

    fn refused(&self) {
        self.0.kick.signal();
    }
}

/// Grows [`ChunkClass::Resident`] only. A request class is filled by
/// [`DmaArena::reserve`] alone and its chunks never retire.
///
/// For disks, whose request memory is derived from the device. A refused
/// resident growth happens at bring-up and is fatal to the driver, and
/// nobody retries a fixed arena's growth, so there is nothing to wake.
#[derive(Clone, Copy, Debug, Default)]
pub struct Fixed;

impl ChunkGrowth for Fixed {
    fn grows(&self, class: ChunkClass) -> bool {
        class == ChunkClass::Resident
    }

    fn refused(&self) {}
}

/// What a chunk's pages may be used for, and so which allocations are
/// served from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkClass {
    /// Memory for the life of the device.
    Resident,
    /// Memory the device only reads.
    Read,
    /// Memory the device reads and writes.
    ReadWrite,
}

impl ChunkClass {
    const COUNT: usize = 3;

    const ALL: [Self; Self::COUNT] = [Self::Resident, Self::Read, Self::ReadWrite];

    const fn index(self) -> usize {
        match self {
            Self::Resident => 0,
            Self::Read => 1,
            Self::ReadWrite => 2,
        }
    }

    /// The class's place in a processor's fragment rows, or `None` for the
    /// class that serves whole pages only.
    const fn fragment_index(self) -> Option<usize> {
        match self {
            Self::Resident => None,
            Self::Read => Some(0),
            Self::ReadWrite => Some(1),
        }
    }

    /// The class in its place in a chunk's state word.
    const fn state_bits(self) -> u64 {
        (self.index() as u64) << CLASS_SHIFT
    }

    /// The class a state word holds.
    const fn of_state(state: u64) -> Self {
        match (state & CLASS_MASK) >> CLASS_SHIFT {
            0 => Self::Resident,
            1 => Self::Read,
            _ => Self::ReadWrite,
        }
    }

    /// What the device may do with a chunk of this class. A read-only
    /// resident class does not exist yet.
    const fn access(self) -> DmaAccess {
        match self {
            Self::Read => DmaAccess::READ,
            Self::Resident | Self::ReadWrite => DmaAccess::READ.union(DmaAccess::WRITE),
        }
    }

    /// Maps `access` for a request-scoped allocation to its chunk class.
    const fn for_request(access: DmaAccess) -> Self {
        if access.contains(DmaAccess::WRITE) {
            Self::ReadWrite
        } else {
            Self::Read
        }
    }
}

/// A cheaply cloneable handle to a [`DmaArena`] implementing
/// [`helios_hal::dma::DmaMemory`] for virtio and other DMA drivers.
pub struct SharedDmaArena<S: ChunkSource, D: ChunkDomain, G: ChunkGrowth>(Arc<DmaArena<S, D, G>>);

impl<S: ChunkSource, D: ChunkDomain, G: ChunkGrowth> Clone for SharedDmaArena<S, D, G> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<S: ChunkSource, D: ChunkDomain, G: ChunkGrowth> SharedDmaArena<S, D, G> {
    pub fn new(arena: Arc<DmaArena<S, D, G>>) -> Self {
        Self(arena)
    }

    pub fn arena(&self) -> &DmaArena<S, D, G> {
        &self.0
    }
}

impl<S: ChunkSource, D: ChunkDomain, G: ChunkGrowth> DmaMemory for SharedDmaArena<S, D, G> {
    type Buffer = ArenaBuffer;
    type ForeignMapping = D::ForeignMapping;

    fn allocate_resident(
        &self,
        layout: Layout,
        _access: DmaAccess,
    ) -> Result<Self::Buffer, DmaError> {
        self.0.allocate(ChunkClass::Resident, layout)
    }

    fn allocate(&self, layout: Layout, access: DmaAccess) -> Result<Self::Buffer, DmaError> {
        self.0.allocate(ChunkClass::for_request(access), layout)
    }

    fn allocate_overwritten(
        &self,
        layout: Layout,
        access: DmaAccess,
    ) -> Result<Self::Buffer, DmaError> {
        self.0
            .allocate_overwritten(ChunkClass::for_request(access), layout)
    }

    fn max_run_bytes(&self) -> usize {
        self.0.max_run_bytes()
    }

    fn want_space(&self) -> DmaSpaceMark {
        self.0.want_space()
    }

    fn space_changed(&self, mark: DmaSpaceMark) -> impl Future<Output = ()> + Send + '_ {
        self.0.space_changed(mark)
    }

    fn short_of_space(&self) -> bool {
        self.0.short_of_space()
    }

    fn space_mark(&self) -> DmaSpaceMark {
        self.0.space_mark()
    }

    fn device_range(&self, bytes: &[u8]) -> Result<DeviceAddress, DmaError> {
        self.0.device_range(bytes)
    }

    fn map_foreign(
        &self,
        range: PhysicalRange,
        access: DmaAccess,
    ) -> Result<Self::ForeignMapping, DmaError> {
        self.0.domain.map_foreign(range, access)
    }

    fn physical_address(&self, bytes: &[u8]) -> Result<u64, DmaError> {
        self.0.domain.physical_address(bytes)
    }

    fn addressing(&self) -> DmaAddressing {
        self.0.domain.addressing()
    }
}

/// A snapshot of an arena's occupancy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArenaStats {
    /// Live chunks the arena holds: published and not retired.
    pub chunks: usize,
    /// The live chunks of each class, indexed Resident, Read, ReadWrite.
    pub chunks_by_class: [usize; ChunkClass::COUNT],
    /// Pages in all of them.
    pub pages: usize,
    /// Pages handed out and not yet freed. A run a processor caches for
    /// fragments counts whole until its row lets go of it.
    pub pages_in_use: usize,
    /// Chunks with no page in use.
    pub empty_chunks: usize,
    /// Chunks recorded in the empty set. Every chunk with no page in use
    /// is in it; one that has been re-entered since may be too.
    pub noted_empty_chunks: usize,
    /// Chunks published since the arena was built.
    pub grown: u64,
    /// Chunks given back to the source since the arena was built.
    pub returned: u64,
}

/// What an allocator refused for space waits on, and what a free checks.
///
/// Lives on a cache line of its own, heap-allocated with raw pointer stability
/// (no `Box` retags when `DmaArena` moves). A refused allocator writes
/// `starved` (through [`DmaArena::want_space`]); a free reads it, and the one
/// free that wins the `swap` that clears it writes `starved` and the signal's
/// generation. The arena outlives every buffer and drains in-flight frees
/// before dropping it, so a chunk header points at it for good.
struct SpaceWaiters {
    /// An allocator was refused and nothing has come back since.
    starved: AtomicBool,
    /// Raised past a waiter's mark by the free that clears `starved`.
    space: ProgressSignal,
}

impl SpaceWaiters {
    /// Raises the space signal when an allocator is starved.
    ///
    /// Called after the caller's update that an allocator may be waiting
    /// for: a free's bitmap and count, or the release of `grow`. The fence
    /// orders that update before the load of `starved`, and pairs with the
    /// fence in [`DmaArena::want_space`]: either this load sees `starved`,
    /// or the waiter's second attempt sees the update. The `swap` makes
    /// one caller per starvation episode the signaller, and happens before
    /// the generation moves, so a waiter that still sees the stale flag
    /// parks on a mark the increment then passes.
    ///
    /// Wait-free without a starved allocator, and otherwise one
    /// interrupt-safe broadcast; safe in an interrupt handler on any
    /// processor.
    fn wake_if_starved(&self) {
        fence(Ordering::SeqCst);
        if self.starved.load(Ordering::Relaxed) && self.starved.swap(false, Ordering::AcqRel) {
            self.space.signal();
        }
    }
}

/// One chunk's out-of-band record, type-stable for the life of the arena.
///
/// The state word holds the pages in use in its low 32 bits, the `RETIRING`
/// flag in bit 33, the chunk's [`ChunkClass`] in bits 34 and 35, and the
/// count of in-flight buffer frees finishing `note_empty` / `wake_starved` in
/// bits 36..64. A header is reused by a later chunk, so a reader that expects
/// a class compares it in the same CAS that checks the flag and the count.
struct Chunk {
    state: CachePadded<AtomicU64>,
    /// One bit per page. The bits past the chunk's last page are set for
    /// good, so a scan never hands them out.
    bitmap: Box<[AtomicU64]>,
    pages: u32,
    /// Provenance-carrying kernel pointer to the chunk's first byte. Written
    /// under `grow` before the chunk is published.
    base: AtomicPtr<u8>,
    /// The device's address of the first byte. Written like `base`.
    device: AtomicU64,
    /// The word of the arena's empty set holding this chunk's bit.
    empty_word: NonNull<AtomicU64>,
    empty_bit: u64,
    /// The arena's space waiters, which a free checks after it gives its
    /// pages back.
    waiters: NonNull<CachePadded<SpaceWaiters>>,
    /// Pages in one fragment run of this chunk: [`FRAGMENT_RUN_PAGES`], or
    /// the whole chunk when it is smaller.
    run_pages: u32,
    /// One count for each place a fragment run can start, indexed by the
    /// run's first page divided by `run_pages`. Out of band, like the
    /// bitmap. A count is meaningful while its run is claimed in the
    /// bitmap and is zero otherwise.
    ///
    /// The count of a run is the units its row still holds plus the
    /// fragments not yet dropped. Starting the run stores [`BIAS`], all of it
    /// the row's. A carve moves one unit from the row to the fragment and
    /// does not touch the count. A fragment's drop subtracts 1
    /// (`fetch_sub`, AcqRel). When the row lets go of the run, which it
    /// does by one CAS of the row, whoever won that CAS subtracts the units
    /// it saw the row still hold (`fetch_sub`, AcqRel): the detach, or the
    /// owner when it replaces a run that cannot take the next fragment.
    /// Whichever subtraction finds the count equal to what it subtracts is
    /// the one that reached zero, and frees the run's pages as a page free
    /// does.
    ///
    /// Orderings: the subtractions are `AcqRel`, so the one that reaches
    /// zero sees every fragment's last use of its bytes before the pages
    /// go back through the bitmap's Release. The starting store is
    /// `Relaxed`: the owner's `AcqRel` CAS that installs the run in its row
    /// publishes it to the detach's Acquire load (and to any concurrent
    /// replacer), and the bitmap's Acquire claim orders it after the previous
    /// use's last subtraction.
    fragment_refs: Box<[AtomicU32]>,
}

impl Chunk {
    fn new(
        pages: usize,
        empty_word: NonNull<AtomicU64>,
        empty_bit: u64,
        waiters: NonNull<CachePadded<SpaceWaiters>>,
    ) -> Self {
        let run_pages = FRAGMENT_RUN_PAGES.min(pages);
        let words = pages.div_ceil(WORD_PAGES);
        let padding = if pages.is_multiple_of(WORD_PAGES) {
            0
        } else {
            u64::MAX << (pages % WORD_PAGES)
        };
        let bitmap = (0..words)
            .map(|word| AtomicU64::new(if word + 1 == words { padding } else { 0 }))
            .collect();
        Self {
            state: CachePadded::new(AtomicU64::new(0)),
            bitmap,
            pages: pages as u32,
            base: AtomicPtr::new(ptr::null_mut()),
            device: AtomicU64::new(0),
            empty_word,
            empty_bit,
            waiters,
            run_pages: run_pages as u32,
            fragment_refs: (0..pages / run_pages).map(|_| AtomicU32::new(0)).collect(),
        }
    }

    /// Gives the pages of a run back while holding `&DmaArena`: clears the
    /// bits, leaves the state word, and wakes a starved allocator. Used when
    /// releasing a detached or replaced fragment run under `&DmaArena` (so
    /// `DmaArena::drop` cannot run concurrently).
    fn free_pages(&self, first_page: usize, pages: usize) {
        self.release(first_page, pages);
        self.leave(pages);
        self.wake_starved();
    }

    /// Subtracts `units` from the count of the run that starts at
    /// `first_page`, and frees the run when that took the count to zero.
    /// Called while `&DmaArena` (or `&mut DmaArena` in `Drop`) is held.
    fn put_run_refs(&self, first_page: usize, units: u32) {
        let count = &self.fragment_refs[first_page / self.run_pages as usize];
        let before = count.fetch_sub(units, Ordering::AcqRel);
        debug_assert!(
            before >= units,
            "a fragment run's count went below zero: {before} less {units}"
        );
        if before == units {
            self.free_pages(first_page, self.run_pages as usize);
        }
    }

    /// Drops one fragment's reference from [`ArenaBuffer::drop`] without
    /// holding a `&Chunk` across the final atomic decrement (preventing LLVM /
    /// Stacked Borrows / Tree Borrows protector UB against a concurrent
    /// [`DmaArena::drop`]).
    ///
    /// # Safety
    ///
    /// `chunk` must point to a live `Chunk` header whose `fragment_refs` entry
    /// for `first_page / run_pages` currently has count `>= 1`.
    unsafe fn drop_fragment(chunk: NonNull<Self>, first_page: usize) {
        let (run_pages, count_ptr) = {
            // SAFETY: `count >= 1` implies the run's pages are counted in
            // `chunk.state`, so `DmaArena::drop` cannot free `chunk` while
            // we read its immutable `run_pages` and locate the atomic counter.
            let chunk_ref = unsafe { chunk.as_ref() };
            let run_pages = chunk_ref.run_pages as usize;
            let count_ptr = ptr::from_ref(&chunk_ref.fragment_refs[first_page / run_pages]);
            (run_pages, count_ptr)
        };
        // SAFETY: `count_ptr` points to the live `AtomicU32` in `chunk` whose
        // count is at least 1 until this `fetch_sub` executes.
        let before = unsafe { &*count_ptr }.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(
            before >= 1,
            "a fragment run's count went below zero: {before} less 1"
        );
        if before == 1 {
            // SAFETY: this thread observed `before == 1`, so the run's pages
            // remain counted in `chunk.state` and belong exclusively to this
            // freer until `drop_pages` releases them.
            unsafe { Self::drop_pages(chunk, first_page, run_pages) };
        }
    }

    /// Releases a page run from [`ArenaBuffer::drop`] without holding `&Chunk`
    /// across the final atomic release, recording an in-flight finish in
    /// `FINISHING_MASK` so a concurrent [`DmaArena::drop`] drains before
    /// freeing `Segment` and `SpaceWaiters`.
    ///
    /// # Safety
    ///
    /// `chunk` must point to a live `Chunk` header in which
    /// `first_page..first_page + pages` are currently allocated and counted in
    /// `chunk.state`.
    unsafe fn drop_pages(chunk: NonNull<Self>, first_page: usize, pages: usize) {
        let (state_ptr, empty_word, empty_bit, waiters) = {
            // SAFETY: `pages` are still counted in `chunk.state`, so
            // `DmaArena::drop` cannot free `chunk` while we clear the bitmap
            // and copy its immutable metadata pointers.
            let chunk_ref = unsafe { chunk.as_ref() };
            chunk_ref.release(first_page, pages);
            (
                ptr::from_ref(&chunk_ref.state),
                chunk_ref.empty_word,
                chunk_ref.empty_bit,
                chunk_ref.waiters,
            )
        };
        // Atomically subtract `pages` from `count` and add 1 to `finishing`:
        // since `count >= pages`, `count - pages` cannot borrow from bit 32.
        let delta = FINISHING_ONE.wrapping_sub(pages as u64);
        // SAFETY: `pages` are still counted in `chunk.state`, keeping `chunk`
        // live until after this `fetch_add` installs `FINISHING_ONE`.
        let before = unsafe { &*state_ptr }.fetch_add(delta, Ordering::Release);
        debug_assert!(
            (before & COUNT_MASK) as usize >= pages,
            "a chunk's page count went below zero"
        );
        debug_assert!(
            (before & FINISHING_MASK) != FINISHING_MASK,
            "a chunk's finishing-free counter overflowed"
        );
        if (before & COUNT_MASK) as usize == pages {
            // SAFETY: `FINISHING_ONE` keeps the owning segment alive until the
            // matching `fetch_sub(FINISHING_ONE)` below.
            let word = unsafe { empty_word.as_ref() };
            word.fetch_or(empty_bit, Ordering::Release);
        }
        // SAFETY: `FINISHING_ONE` keeps `waiters` alive until the matching
        // `fetch_sub(FINISHING_ONE)` below.
        unsafe { waiters.as_ref() }.wake_if_starved();
        // Release `FINISHING_ONE` last via `state_ptr` alone so no `&Chunk`
        // reference is live across the final release.
        // SAFETY: `FINISHING_ONE` keeps `state_ptr` live until this `fetch_sub`
        // executes.
        unsafe { &*state_ptr }.fetch_sub(FINISHING_ONE, Ordering::Release);
    }

    /// Cheap read-only pre-check that the chunk matches `class_bits`, has
    /// capacity for `pages`, and currently appears to have a contiguous free
    /// run of `pages` aligned to `align_pages`.
    ///
    /// Avoids speculative `enter`/`leave` CAS traffic on full or statically
    /// fragmented chunks, ensuring a waiter's retry after `want_space` does
    /// not mutate `state` or self-wake.
    fn may_have_run(&self, pages: usize, align_pages: usize, class_bits: u64) -> bool {
        let state = self.state.load(Ordering::Relaxed);
        if state & (RETIRING | CLASS_MASK) != class_bits
            || (state & COUNT_MASK) as usize + pages > self.pages as usize
        {
            return false;
        }
        if pages <= WORD_PAGES {
            let starts = start_mask(align_pages);
            let word_step = (align_pages / WORD_PAGES).max(1);
            self.bitmap
                .iter()
                .step_by(word_step)
                .any(|word| fit_mask(!word.load(Ordering::Relaxed), pages) & starts != 0)
        } else {
            let words = pages.div_ceil(WORD_PAGES);
            let Some(last_start) = self.bitmap.len().checked_sub(words) else {
                return false;
            };
            let tail_mask = run_mask(pages - (words - 1) * WORD_PAGES);
            let word_step = (align_pages / WORD_PAGES).max(1);
            (0..=last_start).step_by(word_step).any(|start| {
                self.bitmap[start..start + words - 1]
                    .iter()
                    .all(|word| word.load(Ordering::Relaxed) == 0)
                    && self.bitmap[start + words - 1].load(Ordering::Relaxed) & tail_mask == 0
            })
        }
    }

    /// Reserves `pages` of the chunk's capacity, or refuses when the chunk
    /// is retiring, is not of the class `class_bits` holds, or cannot hold
    /// them.
    fn enter(&self, pages: usize, class_bits: u64) -> bool {
        let mut state = self.state.load(Ordering::Relaxed);
        loop {
            if state & (RETIRING | CLASS_MASK) != class_bits
                || (state & COUNT_MASK) as usize + pages > self.pages as usize
            {
                return false;
            }
            match self.state.compare_exchange_weak(
                state,
                state + pages as u64,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(now) => state = now,
            }
        }
    }

    /// Gives back `pages` of capacity [`Chunk::enter`] reserved, and notes
    /// the chunk in the empty set when it was the last of them.
    ///
    /// Called only while `&DmaArena` is held (or sequentially in
    /// [`DmaArena::drop`]).
    fn leave(&self, pages: usize) {
        let before = self.state.fetch_sub(pages as u64, Ordering::Release);
        debug_assert!(
            (before & COUNT_MASK) as usize >= pages,
            "a chunk's page count went below zero"
        );
        if (before & COUNT_MASK) as usize == pages {
            self.note_empty();
        }
    }

    /// Raises the arena's space signal when an allocator is starved.
    ///
    /// Called after the free's bitmap and count updates; see
    /// [`SpaceWaiters::wake_if_starved`] for the protocol.
    fn wake_starved(&self) {
        // SAFETY: `&self` is borrowed from a live `&DmaArena` (or sequentially
        // in `DmaArena::drop` before `waiters` is freed).
        unsafe { self.waiters.as_ref() }.wake_if_starved();
    }

    fn note_empty(&self) {
        // SAFETY: `self.empty_word` points into the owning segment's raw
        // `empty` slice, which is freed only when `DmaArena::drop` drops the
        // segment after all buffers and finishing frees complete.
        let word = unsafe { self.empty_word.as_ref() };
        word.fetch_or(self.empty_bit, Ordering::Release);
    }

    fn pages_in_use(&self) -> usize {
        (self.state.load(Ordering::Acquire) & COUNT_MASK) as usize
    }

    /// Claims a run of `pages` (at most one word's worth) that stays inside
    /// one bitmap word and starts at a multiple of `align_pages`, and
    /// returns its first page.
    fn claim_within_word(&self, pages: usize, align_pages: usize) -> Option<usize> {
        let starts = start_mask(align_pages);
        let word_step = (align_pages / WORD_PAGES).max(1);
        for (index, word) in self.bitmap.iter().enumerate().step_by(word_step) {
            let mut current = word.load(Ordering::Relaxed);
            loop {
                let fits = fit_mask(!current, pages) & starts;
                if fits == 0 {
                    break;
                }
                let at = fits.trailing_zeros() as usize;
                match word.compare_exchange_weak(
                    current,
                    current | (run_mask(pages) << at),
                    Ordering::Acquire,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => return Some(index * WORD_PAGES + at),
                    Err(now) => current = now,
                }
            }
        }
        None
    }

    /// Claims a run of more than one word's worth of pages. It starts at a
    /// word boundary that is a multiple of `align_pages`, so every word but
    /// the last is wholly the run's.
    fn claim_across_words(&self, pages: usize, align_pages: usize) -> Option<usize> {
        let words = pages.div_ceil(WORD_PAGES);
        let tail = pages - (words - 1) * WORD_PAGES;
        let word_step = (align_pages / WORD_PAGES).max(1);
        (0..=self.bitmap.len().checked_sub(words)?)
            .step_by(word_step)
            .find(|&start| self.claim_words(start, words, tail))
            .map(|start| start * WORD_PAGES)
    }

    /// Claims `words` words from `start`: whole ones, then the low `tail`
    /// bits of the last. On a bit already taken it gives back what it
    /// claimed and reports failure.
    fn claim_words(&self, start: usize, words: usize, tail: usize) -> bool {
        for claimed in 0..words {
            let mask = if claimed + 1 == words {
                run_mask(tail)
            } else {
                u64::MAX
            };
            let word = &self.bitmap[start + claimed];
            let mut current = word.load(Ordering::Relaxed);
            loop {
                if current & mask != 0 {
                    // The words claimed so far were wholly free and are
                    // wholly ours, so giving them back clears them.
                    for undone in &self.bitmap[start..start + claimed] {
                        undone.store(0, Ordering::Release);
                    }
                    return false;
                }
                match word.compare_exchange_weak(
                    current,
                    current | mask,
                    Ordering::Acquire,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(now) => current = now,
                }
            }
        }
        true
    }

    /// Clears the bits of a run.
    fn release(&self, first_page: usize, pages: usize) {
        let mut page = first_page;
        let mut left = pages;
        while left > 0 {
            let bit = page % WORD_PAGES;
            let take = left.min(WORD_PAGES - bit);
            self.bitmap[page / WORD_PAGES].fetch_and(!(run_mask(take) << bit), Ordering::Release);
            page += take;
            left -= take;
        }
    }
}

/// The low `pages` bits set. `pages` is at most one word.
const fn run_mask(pages: usize) -> u64 {
    if pages == WORD_PAGES {
        u64::MAX
    } else {
        (1 << pages) - 1
    }
}

/// The bits of `free` at which `pages` consecutive set bits begin.
///
/// Each round doubles the span a set bit vouches for: after covering
/// `covered` pages, bit `p` is set when `p..p + covered` are all free.
fn fit_mask(free: u64, pages: usize) -> u64 {
    let mut fits = free;
    let mut covered = 1;
    while covered < pages {
        let step = covered.min(pages - covered);
        fits &= fits >> step;
        covered += step;
    }
    fits
}

/// The bit positions a run aligned to `align_pages` may start at inside
/// one word.
const fn start_mask(align_pages: usize) -> u64 {
    if align_pages >= WORD_PAGES {
        return 1;
    }
    let mut mask = 0;
    let mut bit = 0;
    while bit < WORD_PAGES {
        mask |= 1 << bit;
        bit += align_pages;
    }
    mask
}

/// What a fragment row holds while it caches a run, decoded.
///
/// The row is one `AtomicU64`, from the low bits up: `held` in
/// [`HELD_BITS`], `offset` in [`OFFSET_BITS`], `run` in [`RUN_BITS`], and
/// `slot` in the rest ([`SLOT_BITS`]). Each width is the smallest that names
/// every value its field takes: [`BIAS`], the run's byte length
/// ([`FRAGMENT_RUN_BYTES`]), the runs of a chunk ([`MAX_RUNS_PER_CHUNK`],
/// what is left of the word), and the chunk slots ([`MAX_CHUNKS`]). A row
/// that caches a run always holds a unit, so a live row is never the empty
/// word, which means no run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RunRow {
    /// The slot of the run's chunk.
    slot: usize,
    /// The run's index in its chunk: its first page over the run's pages.
    run: usize,
    /// Bytes of the run the carves so far span, alignment padding
    /// included: where the next fragment may start.
    offset: usize,
    /// Units of the run's count the row still holds.
    held: u32,
}

impl RunRow {
    /// The word of a row that caches no run.
    const EMPTY: u64 = 0;

    const fn mask(bits: u32) -> u64 {
        (1 << bits) - 1
    }

    fn pack(self) -> u64 {
        debug_assert!(self.slot < MAX_CHUNKS && self.run < MAX_RUNS_PER_CHUNK);
        debug_assert!(self.offset <= FRAGMENT_RUN_BYTES && (1..=BIAS).contains(&self.held));
        (self.slot as u64) << SLOT_SHIFT
            | (self.run as u64) << RUN_SHIFT
            | (self.offset as u64) << OFFSET_SHIFT
            | u64::from(self.held)
    }

    /// The run a word caches, or `None` for the empty word.
    fn unpack(word: u64) -> Option<Self> {
        (word != Self::EMPTY).then(|| Self {
            slot: (word >> SLOT_SHIFT) as usize,
            run: ((word >> RUN_SHIFT) & Self::mask(RUN_BITS)) as usize,
            offset: ((word >> OFFSET_SHIFT) & Self::mask(OFFSET_BITS)) as usize,
            held: (word & Self::mask(HELD_BITS)) as u32,
        })
    }
}

/// One processor's cache of the run it carves fragments from, for one
/// request class: a [`RunRow`] word, empty when it caches nothing.
///
/// Written by CAS only: by the tasks running on the processor, and by the
/// maintenance task's detach.
struct FragmentCache {
    row: AtomicU64,
}

impl FragmentCache {
    #[cfg(not(loom))]
    const fn new() -> Self {
        Self {
            row: AtomicU64::new(RunRow::EMPTY),
        }
    }

    #[cfg(loom)]
    fn new() -> Self {
        Self {
            row: AtomicU64::new(RunRow::EMPTY),
        }
    }
}

/// A segment of the chunk table: headers, and the bits that note which of
/// them have been empty.
///
/// `empty` is stored as a raw `NonNull<AtomicU64>` plus length (never a `Box`
/// inside `Segment`) so that moving `Segment` into its heap allocation does
/// not retag the backing slice and invalidate every `Chunk::empty_word`
/// pointer derived from it.
struct Segment {
    chunks: Box<[Chunk]>,
    empty_ptr: NonNull<AtomicU64>,
    empty_len: usize,
}

impl Segment {
    fn new(
        headers: usize,
        pages_per_chunk: usize,
        waiters: NonNull<CachePadded<SpaceWaiters>>,
    ) -> Self {
        let empty_box: Box<[AtomicU64]> = (0..headers.div_ceil(WORD_PAGES))
            .map(|_| AtomicU64::new(0))
            .collect();
        let empty_len = empty_box.len();
        let empty_raw = Box::into_raw(empty_box).cast::<AtomicU64>();
        let empty_ptr = NonNull::new(empty_raw).expect("boxed slice is non-null");
        let chunks = (0..headers)
            .map(|header| {
                let word_index = header / WORD_PAGES;
                // SAFETY: `word_index < empty_len`, so `add(word_index)` stays
                // within the freshly leaked `empty_box` allocation.
                let word_ptr = unsafe { empty_ptr.as_ptr().add(word_index) };
                // SAFETY: `empty_ptr` is non-null and `word_ptr` is within the
                // same allocation, so it is non-null.
                let empty_word = unsafe { NonNull::new_unchecked(word_ptr) };
                Chunk::new(
                    pages_per_chunk,
                    empty_word,
                    1 << (header % WORD_PAGES),
                    waiters,
                )
            })
            .collect();
        Self {
            chunks,
            empty_ptr,
            empty_len,
        }
    }

    fn empty_words(&self) -> &[AtomicU64] {
        // SAFETY: `empty_ptr` points to `empty_len` initialized `AtomicU64`
        // words that stay live until `Segment::drop`.
        unsafe { core::slice::from_raw_parts(self.empty_ptr.as_ptr(), self.empty_len) }
    }
}

impl Drop for Segment {
    fn drop(&mut self) {
        let slice = ptr::slice_from_raw_parts_mut(self.empty_ptr.as_ptr(), self.empty_len);
        // SAFETY: `empty_ptr` and `empty_len` came from `Box::into_raw` in
        // `Segment::new`, and `&mut self` is only reached in `DmaArena::drop`
        // after all buffers and finishing frees have drained.
        drop(unsafe { Box::from_raw(slice) });
    }
}

/// The segment and the position in it of chunk slot `slot`.
fn locate(slot: usize) -> (usize, usize) {
    let segment = (slot / FIRST_SEGMENT_CHUNKS + 1).ilog2() as usize;
    (segment, slot - FIRST_SEGMENT_CHUNKS * ((1 << segment) - 1))
}

/// What a task holds while it is the arena's only writer of the chunk map,
/// the chunk headers and the retired-slot list. Dropping it releases the
/// lock and then raises the space signal when an allocator is starved:
/// whoever was refused with [`DmaError::Replenishing`] while it was held
/// asks again, whatever the holder did.
struct GrowGuard<'a> {
    state: ManuallyDrop<MutexGuard<'a, GrowState>>,
    waiters: &'a SpaceWaiters,
}

/// What `grow` guards besides the right to write.
struct GrowState {
    /// Slots of retired chunks, whose headers the next publication reuses.
    retired_slots: Vec<u32>,
}

impl Deref for GrowGuard<'_> {
    type Target = GrowState;

    fn deref(&self) -> &GrowState {
        &self.state
    }
}

impl DerefMut for GrowGuard<'_> {
    fn deref_mut(&mut self) -> &mut GrowState {
        &mut self.state
    }
}

impl GrowGuard<'_> {
    /// Releases the lock without the wake, for an allocation whose own
    /// growth the source refused.
    ///
    /// The wake would only reach the allocator itself: it set `starved`
    /// (through [`DmaArena::want_space`]) before this attempt, and its
    /// release would consume the flag and raise the signal past the mark
    /// the allocator is about to park on, so it would never park. Whoever
    /// was refused with [`DmaError::Replenishing`] meanwhile is woken by
    /// the release that follows the retry the `refused` bit and the kick
    /// start, or by a free.
    fn release_silently(self) {
        let mut guard = ManuallyDrop::new(self);
        // SAFETY: the guard is never used or dropped again, so the lock
        // guard is dropped exactly once, here.
        unsafe { ManuallyDrop::drop(&mut guard.state) };
    }
}

impl Drop for GrowGuard<'_> {
    fn drop(&mut self) {
        // SAFETY: the lock guard is dropped exactly once, here, and not
        // used again. It goes first: a waiter this wake releases asks for
        // the lock at once, and would find it held and park again.
        unsafe { ManuallyDrop::drop(&mut self.state) };
        self.waiters.wake_if_starved();
    }
}

/// One leaf of the chunk map: the entries of [`LEAF_CHUNKS`] consecutive
/// chunk numbers.
struct Leaf {
    /// The chunk's device address with bit 0 set, or `0` for no chunk.
    /// A chunk's device address is page aligned, so bit 0 is free.
    entries: [AtomicU64; LEAF_CHUNKS],
}

/// The kernel address of a chunk to the device's address of it, with
/// lock-free readers and a single writer.
///
/// A two-level direct map over the chunk number relative to the source's
/// span. The root is a fixed array sized from the span at construction. A
/// leaf is allocated under `grow` and published (Release) into the root,
/// and is freed only when the arena drops, so a reader never meets a freed
/// leaf. Removing a chunk is one store, and the memory is bounded by the
/// span, not by how often chunks come and go.
struct ChunkMap {
    span: Range<usize>,
    chunk_bytes: usize,
    /// The chunk number of the span's first byte.
    first: usize,
    root: Box<[AtomicPtr<Leaf>]>,
}

impl ChunkMap {
    fn new(span: Range<usize>, chunk_bytes: usize) -> Self {
        assert!(
            span.start < span.end,
            "a chunk source's span {span:x?} is empty"
        );
        let first = span.start / chunk_bytes;
        let last = (span.end - 1) / chunk_bytes;
        Self {
            span,
            chunk_bytes,
            first,
            root: (0..(last - first) / LEAF_CHUNKS + 1)
                .map(|_| AtomicPtr::new(ptr::null_mut()))
                .collect(),
        }
    }

    /// The leaf and the entry of the chunk `address` lies in, or `None`
    /// for an address outside the span.
    fn position(&self, address: usize) -> Option<(usize, usize)> {
        if address < self.span.start || address >= self.span.end {
            return None;
        }
        let number = (address / self.chunk_bytes).checked_sub(self.first)?;
        let leaf = number / LEAF_CHUNKS;
        (leaf < self.root.len()).then_some((leaf, number % LEAF_CHUNKS))
    }

    /// The device's address of the first byte of the chunk `address` lies
    /// in.
    fn lookup(&self, address: usize) -> Option<u64> {
        let (leaf, entry) = self.position(address)?;
        let leaf = self.root[leaf].load(Ordering::Acquire);
        if leaf.is_null() {
            return None;
        }
        // SAFETY: a published leaf is live until the arena drops.
        let entry = unsafe { &*leaf }.entries[entry].load(Ordering::Acquire);
        (entry != 0).then_some(entry & !1)
    }

    /// Records the chunk at `address`, allocating its leaf first when it
    /// is the first chunk of its leaf.
    fn insert(&self, _grow: &GrowGuard<'_>, address: usize, device: u64) {
        assert!(
            address >= self.span.start
                && address
                    .checked_add(self.chunk_bytes)
                    .is_some_and(|end| end <= self.span.end),
            "a chunk at {address:#x}..{:#x} lies outside its source's span {:x?}",
            address.wrapping_add(self.chunk_bytes),
            self.span
        );
        let (leaf, entry) = self
            .position(address)
            .unwrap_or_else(|| panic!("a chunk at {address:#x} lies outside its source's span"));
        debug_assert!(
            device & 1 == 0,
            "a chunk's device address {device:#x} is not page aligned"
        );
        let mut at = self.root[leaf].load(Ordering::Relaxed);
        if at.is_null() {
            at = Box::into_raw(Box::new(Leaf {
                entries: core::array::from_fn(|_| AtomicU64::new(0)),
            }));
            self.root[leaf].store(at, Ordering::Release);
        }
        // SAFETY: the leaf is live until the arena drops.
        let slot = &unsafe { &*at }.entries[entry];
        debug_assert!(
            slot.load(Ordering::Relaxed) == 0,
            "the chunk at {address:#x} is already in the chunk map"
        );
        slot.store(device | 1, Ordering::Release);
    }

    /// Forgets the chunk at `address`.
    fn remove(&self, _grow: &GrowGuard<'_>, address: usize) {
        let (leaf, entry) = self
            .position(address)
            .unwrap_or_else(|| panic!("a chunk at {address:#x} lies outside its source's span"));
        let leaf = self.root[leaf].load(Ordering::Relaxed);
        assert!(
            !leaf.is_null(),
            "the chunk at {address:#x} was never in the chunk map"
        );
        // SAFETY: the leaf is live until the arena drops.
        unsafe { &*leaf }.entries[entry].store(0, Ordering::Release);
    }
}

impl Drop for ChunkMap {
    fn drop(&mut self) {
        for leaf in &mut self.root {
            let leaf = atomic_ptr_get_mut(leaf);
            if !leaf.is_null() {
                // SAFETY: the pointer came from `Box::into_raw` in
                // `insert`, and `&mut self` excludes every reader.
                drop(unsafe { Box::from_raw(leaf) });
            }
        }
    }
}

/// What the pages of a run hold when an allocation returns it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fill {
    /// Zeroes.
    Zeroed,
    /// Whatever the pages held: the caller writes every byte first.
    Unspecified,
}

/// The pages a buffer owns, or shares as a fragment.
#[derive(Clone, Copy)]
struct Run {
    first_page: usize,
    pages: usize,
    /// Whether the buffer is one fragment of the run, which other
    /// fragments share, and not the run itself.
    fragment: bool,
}

/// What `grow` writes besides the chunk map and the headers: the chunk
/// slots published and the counters. One line, written only under `grow`.
struct GrowCounters {
    /// Chunk slots published: the headers a scan walks. A retired chunk's
    /// slot stays counted until a later publication reuses it.
    slots: AtomicUsize,
    /// Chunks published, reused slots included.
    grown: AtomicU64,
    /// Chunks given back to the source.
    returned: AtomicU64,
}

/// Why one growth did not publish a chunk.
enum GrowError {
    /// The source refused the lend.
    Refused,
    /// The domain refused the map; the chunk went back to the source.
    Domain(DmaError),
}

/// The memory one device reaches.
///
/// `D` maps and unmaps its chunks, and `G` says which allocations lend a
/// chunk for it.
pub struct DmaArena<S: ChunkSource, D: ChunkDomain, G: ChunkGrowth> {
    chunk_bytes: usize,
    pages_per_chunk: usize,
    /// The chunk table. A segment is allocated and published (Release)
    /// under `grow` and freed only when the arena drops.
    segments: [AtomicPtr<Segment>; SEGMENT_COUNT],
    counters: CachePadded<GrowCounters>,
    /// One bit per class whose lend the source refused to an allocation
    /// and that nobody has retried since. Set by an allocator (Release),
    /// swapped to zero by [`DmaArenas::grow_refused`]. On a line of its
    /// own, because allocators on every processor write it while the
    /// source is dry.
    refused: CachePadded<AtomicU8>,
    map: ChunkMap,
    /// Per processor and class, the slot of the chunk the last allocation
    /// there came from.
    hints: Box<[CachePadded<[AtomicU32; ChunkClass::COUNT]>]>,
    /// Per processor and request class, the run its fragments are carved
    /// from, indexed by [`ChunkClass::fragment_index`].
    frags: Box<[CachePadded<[FragmentCache; FRAGMENT_CLASSES]>]>,
    /// Pages in a fragment run: [`FRAGMENT_RUN_PAGES`], or the whole chunk
    /// when it is smaller.
    run_pages: usize,
    /// Serialises the allocations that span bitmap words.
    runs: SpinMutex<()>,
    /// Serialises the writers of the chunk table and the chunk map.
    grow: Mutex<GrowState>,
    /// Raw pointer to the heap-allocated `CachePadded<SpaceWaiters>` so moving
    /// `DmaArena` never retags it or invalidates `Chunk::waiters`. Leaked when
    /// `DmaArena::drop` panics with a live page, and freed only after all live
    /// pages and finishing drops have drained.
    waiters: NonNull<CachePadded<SpaceWaiters>>,
    source: S,
    domain: D,
    growth: G,
}

// SAFETY: `S`, `D`, `G` are `Send + Sync`; `segments` and `waiters` point to
// arena-owned heap allocations accessed only through atomics and synchronized
// locks until `DmaArena::drop` drains all buffers and finishing frees.
unsafe impl<S: ChunkSource, D: ChunkDomain, G: ChunkGrowth> Send for DmaArena<S, D, G> {}
// SAFETY: All interior mutation on `&DmaArena` is synchronized through atomics,
// `runs` (`SpinMutex`), or `grow` (`Mutex`), and `waiters` is immutable in
// address and synchronized via atomics / `ProgressSignal`.
unsafe impl<S: ChunkSource, D: ChunkDomain, G: ChunkGrowth> Sync for DmaArena<S, D, G> {}

impl<S: ChunkSource, D: ChunkDomain, G: ChunkGrowth> DmaArena<S, D, G> {
    /// An arena with no chunks, for `processors` processors, whose chunks
    /// are `chunk_bytes` each. [`DmaArena::reserve`] fills it, and
    /// `growth` decides which allocations fill it further.
    ///
    /// `chunk_bytes` is a power of two and at least a page, and at least
    /// as large as the largest run the arena will be asked for. `processors`
    /// must be at least 1.
    pub fn new(source: S, domain: D, growth: G, chunk_bytes: usize, processors: usize) -> Self {
        assert!(
            processors > 0,
            "a DMA arena requires at least one processor"
        );
        assert!(
            chunk_bytes.is_power_of_two() && chunk_bytes >= PAGE_BYTES,
            "a DMA chunk is a power of two of at least a page, not {chunk_bytes} bytes"
        );
        assert!(
            chunk_bytes / PAGE_BYTES <= u32::MAX as usize,
            "a DMA chunk of {chunk_bytes} bytes has more pages than its state word counts"
        );
        let run_pages = FRAGMENT_RUN_PAGES.min(chunk_bytes / PAGE_BYTES);
        assert!(
            chunk_bytes / PAGE_BYTES / run_pages <= MAX_RUNS_PER_CHUNK,
            "a DMA chunk of {chunk_bytes} bytes has more fragment runs than a row names"
        );
        let waiters = NonNull::new(Box::into_raw(Box::new(CachePadded::new(SpaceWaiters {
            starved: AtomicBool::new(false),
            space: ProgressSignal::new(),
        }))))
        .expect("boxed waiters are non-null");
        Self {
            chunk_bytes,
            pages_per_chunk: chunk_bytes / PAGE_BYTES,
            segments: core::array::from_fn(|_| AtomicPtr::new(ptr::null_mut())),
            counters: CachePadded::new(GrowCounters {
                slots: AtomicUsize::new(0),
                grown: AtomicU64::new(0),
                returned: AtomicU64::new(0),
            }),
            refused: CachePadded::new(AtomicU8::new(0)),
            map: ChunkMap::new(source.span(), chunk_bytes),
            hints: (0..processors)
                .map(|_| CachePadded::new(core::array::from_fn(|_| AtomicU32::new(0))))
                .collect(),
            frags: (0..processors)
                .map(|_| CachePadded::new(core::array::from_fn(|_| FragmentCache::new())))
                .collect(),
            run_pages,
            runs: SpinMutex::new(()),
            grow: Mutex::new(GrowState {
                retired_slots: Vec::new(),
            }),
            waiters,
            source,
            domain,
            growth,
        }
    }

    fn waiters(&self) -> &SpaceWaiters {
        // SAFETY: `self.waiters` stays live for the lifetime of `&self` (and
        // is freed only at the very end of `DmaArena::drop`).
        unsafe { self.waiters.as_ref() }
    }

    /// The `grow` guard, when nobody holds it.
    fn try_grow(&self) -> Option<GrowGuard<'_>> {
        self.grow.try_lock().map(|state| GrowGuard {
            state: ManuallyDrop::new(state),
            waiters: self.waiters(),
        })
    }

    /// The `grow` guard, waiting for its holder.
    async fn lock_grow(&self) -> GrowGuard<'_> {
        GrowGuard {
            state: ManuallyDrop::new(self.grow.lock().await),
            waiters: self.waiters(),
        }
    }

    /// Declares that the caller was refused and will wait for space, and
    /// returns the space signal's generation as of that declaration.
    ///
    /// Marks the arena starved, so the next free raises the signal, and
    /// fences. The caller then allocates once more, and only if that is
    /// refused too parks on [`DmaArena::space_changed`] with the mark.
    ///
    /// Wait-free, task context, any processor.
    pub fn want_space(&self) -> DmaSpaceMark {
        let mark = self.space_mark();
        self.waiters().starved.store(true, Ordering::Relaxed);
        fence(Ordering::SeqCst);
        mark
    }

    /// Resolves once a page was freed after `mark`, or a signal was
    /// otherwise raised after it.
    ///
    /// Resolving says an allocation is worth asking for again, not that it
    /// will succeed.
    pub fn space_changed(&self, mark: DmaSpaceMark) -> impl Future<Output = ()> + Send + '_ {
        self.waiters()
            .space
            .changed(ProgressMark::from_generation(mark.get()))
    }

    /// Whether an allocation was refused and no page has come back since.
    ///
    /// Only a hint: the next allocation is the authority.
    pub fn short_of_space(&self) -> bool {
        self.waiters().starved.load(Ordering::Acquire)
    }

    /// Samples the space signal's generation without marking the arena
    /// starved, for a waiter that asks for no memory.
    pub fn space_mark(&self) -> DmaSpaceMark {
        DmaSpaceMark::new(self.waiters().space.mark().generation())
    }

    /// Bytes in each chunk.
    pub fn chunk_bytes(&self) -> usize {
        self.chunk_bytes
    }

    /// Lends, maps and publishes `chunks` chunks of `class`, so a
    /// request class has the memory its device's requests need before the
    /// first one is made.
    ///
    /// A refusal leaves the chunks already published in place. Task
    /// context; waits for the `grow` lock.
    pub async fn reserve(&self, class: ChunkClass, chunks: usize) -> Result<(), DmaError> {
        let mut grow = self.lock_grow().await;
        for _ in 0..chunks {
            self.grow_one(&mut grow, class)
                .map_err(|error| match error {
                    GrowError::Refused => DmaError::Exhausted {
                        bytes: self.chunk_bytes,
                    },
                    GrowError::Domain(error) => error,
                })?;
        }
        Ok(())
    }

    /// Lends one chunk, maps it for `class`, and publishes it. Returns the
    /// slot it was published in.
    ///
    /// The guard makes the caller the only writer. The chunk is allocatable
    /// only once published, so a buffer from it always resolves in
    /// [`DmaArena::device_range`].
    fn grow_one(&self, grow: &mut GrowGuard<'_>, class: ChunkClass) -> Result<usize, GrowError> {
        let chunk = self
            .source
            .lend(self.chunk_bytes)
            .ok_or(GrowError::Refused)?;
        assert_eq!(
            chunk.bytes(),
            self.chunk_bytes,
            "a source lent {} bytes to an arena of {}-byte chunks",
            chunk.bytes(),
            self.chunk_bytes
        );
        assert!(
            chunk.start().is_multiple_of(self.chunk_bytes),
            "a chunk at {:#x} is not aligned to its {} bytes",
            chunk.start(),
            self.chunk_bytes
        );
        let device = match self.domain.map(chunk, class.access()) {
            Ok(device) => device,
            Err(error) => {
                self.source.take_back(chunk);
                return Err(GrowError::Domain(error));
            }
        };
        Ok(self.publish(grow, class, chunk, device))
    }

    /// Makes a mapped chunk allocatable, in this order: the header's
    /// address fields, the chunk map entry, the state word with the class
    /// and a count of zero (preserving any `FINISHING_MASK` from a prior
    /// incarnation), the empty-set bit, and for a new slot the slot count.
    /// Each of the Release stores is what the reader that follows it Acquires,
    /// so whoever finds the chunk finds it whole.
    fn publish(
        &self,
        grow: &mut GrowGuard<'_>,
        class: ChunkClass,
        chunk: LentChunk,
        device: DeviceAddress,
    ) -> usize {
        let (slot, new_slot) = match grow.retired_slots.pop() {
            Some(slot) => (slot as usize, false),
            None => (self.counters.slots.load(Ordering::Relaxed), true),
        };
        assert!(
            slot < MAX_CHUNKS,
            "a DMA arena holds at most {MAX_CHUNKS} chunks"
        );
        let (index, position) = locate(slot);
        let mut segment = self.segments[index].load(Ordering::Relaxed);
        if segment.is_null() {
            segment = Box::into_raw(Box::new(Segment::new(
                FIRST_SEGMENT_CHUNKS << index,
                self.pages_per_chunk,
                self.waiters,
            )));
            self.segments[index].store(segment, Ordering::Release);
        }
        // SAFETY: the segment is live until the arena drops.
        let header = &unsafe { &*segment }.chunks[position];
        header
            .base
            .store(chunk.as_ptr().as_ptr(), Ordering::Relaxed);
        header.device.store(device.get(), Ordering::Relaxed);
        self.map.insert(grow, chunk.start(), device.get());
        let mut state = header.state.load(Ordering::Relaxed);
        loop {
            debug_assert_eq!(
                state & COUNT_MASK,
                0,
                "a reused chunk header still had pages in use"
            );
            let next = (state & FINISHING_MASK) | class.state_bits();
            match header.state.compare_exchange_weak(
                state,
                next,
                Ordering::Release,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(now) => state = now,
            }
        }
        header.note_empty();
        if new_slot {
            self.counters.slots.store(slot + 1, Ordering::Release);
        }
        self.counters.grown.fetch_add(1, Ordering::Relaxed);
        slot
    }

    /// Zeroed pages for `layout`, from a chunk of `class`.
    ///
    /// The run is contiguous in the device's address space, inside one
    /// chunk, rounded up to whole pages, and aligned as `layout` asks.
    ///
    /// Task context only.
    pub fn allocate(&self, class: ChunkClass, layout: Layout) -> Result<ArenaBuffer, DmaError> {
        self.take(class, layout, Fill::Zeroed)
    }

    /// [`DmaArena::allocate`] without the pass that zeroes the pages: the
    /// run holds whatever its pages held, which may be bytes a device
    /// wrote after the run before went back.
    ///
    /// The caller writes every byte of the run before anything reads it:
    /// a transfer run is filled whole before a device reads it, or is
    /// accepted only after a device wrote it whole. The out-of-band
    /// metadata never lives in the pages, so stale bytes in them reach
    /// nothing the allocator reads.
    ///
    /// Concurrency contract as [`DmaArena::allocate`]: task context, any
    /// processor, lock-free within one bitmap word.
    pub fn allocate_overwritten(
        &self,
        class: ChunkClass,
        layout: Layout,
    ) -> Result<ArenaBuffer, DmaError> {
        self.take(class, layout, Fill::Unspecified)
    }

    /// The longest run an allocation can be: one chunk, which a run never
    /// spans.
    pub fn max_run_bytes(&self) -> usize {
        self.chunk_bytes
    }

    fn take(&self, class: ChunkClass, layout: Layout, fill: Fill) -> Result<ArenaBuffer, DmaError> {
        let bytes = layout.size();
        if bytes == 0 {
            return Err(DmaError::InvalidLength {
                bytes,
                required_multiple: 1,
            });
        }
        let pages = bytes.div_ceil(PAGE_BYTES);
        if pages > self.pages_per_chunk || layout.align() > self.chunk_bytes {
            return Err(DmaError::TooLarge {
                bytes,
                limit: self.chunk_bytes,
            });
        }
        if bytes < PAGE_BYTES
            && layout.align() <= PAGE_BYTES
            && let Some(cache) = self.fragment_cache(class)
        {
            return self.take_fragment(cache, class, layout, fill);
        }
        let align_pages = layout.align().div_ceil(PAGE_BYTES);
        let (slot, first_page) = self.locate(class, pages, align_pages, bytes)?;
        let run = Run {
            first_page,
            pages,
            fragment: false,
        };
        Ok(self.buffer(self.chunk(slot), run, first_page * PAGE_BYTES, bytes, fill))
    }

    /// Claims a run of `pages` pages aligned to `align_pages` from a chunk
    /// of `class`, growing the arena when none has room and its policy
    /// grows the class. Returns the chunk's slot and the run's first page.
    /// `bytes` is what the caller asked for, which a refusal names.
    fn locate(
        &self,
        class: ChunkClass,
        pages: usize,
        align_pages: usize,
        bytes: usize,
    ) -> Result<(usize, usize), DmaError> {
        if let Some(found) = self.find(class, pages, align_pages) {
            return Ok(found);
        }
        if !self.growth.grows(class) {
            return Err(DmaError::Exhausted { bytes });
        }
        // One growth at a time. The holder wakes whoever was refused here
        // when it lets go, unless its own lend was refused: that release
        // is silent (`GrowGuard::release_silently`).
        let Some(mut grow) = self.try_grow() else {
            return Err(DmaError::Replenishing { bytes });
        };
        loop {
            // A growth or a free may have landed while the lock was out of
            // reach.
            if let Some(found) = self.find(class, pages, align_pages) {
                return Ok(found);
            }
            match self.grow_one(&mut grow, class) {
                Ok(slot) => {
                    let hint = self.hint(class);
                    hint.store(slot as u32, Ordering::Relaxed);
                }
                Err(GrowError::Refused) => {
                    // The bit first, then the kick: the maintenance pass
                    // samples the kick before it reads the bits.
                    self.refused.fetch_or(1 << class.index(), Ordering::Release);
                    self.growth.refused();
                    grow.release_silently();
                    return Err(DmaError::Exhausted { bytes });
                }
                Err(GrowError::Domain(error)) => return Err(error),
            }
        }
    }

    /// Claims a run of `pages` pages aligned to `align_pages` from a
    /// published chunk of `class`, starting at the executing processor's
    /// hint. Returns the chunk's slot and the run's first page.
    fn find(&self, class: ChunkClass, pages: usize, align_pages: usize) -> Option<(usize, usize)> {
        let hint = self.hint(class);
        let first = hint.load(Ordering::Relaxed) as usize;
        let slots = self.counters.slots.load(Ordering::Acquire);
        for step in 0..slots {
            let slot = (first + step) % slots;
            let Some(first_page) = self.claim(self.chunk(slot), class, pages, align_pages) else {
                continue;
            };
            if slot != first {
                hint.store(slot as u32, Ordering::Relaxed);
            }
            return Some((slot, first_page));
        }
        None
    }

    /// The executing processor's fragment row for `class`, or `None` for
    /// the class that serves whole pages only.
    fn fragment_cache(&self, class: ChunkClass) -> Option<&FragmentCache> {
        let index = class.fragment_index()?;
        let processor = current_processor().id() as usize;
        let row = self.frags.get(processor).unwrap_or_else(|| {
            panic!(
                "processor {processor} has no fragment row among the DMA arena's {}",
                self.frags.len()
            )
        });
        Some(&row[index])
    }

    /// A fragment of `layout` (under a page, aligned to at most one) from
    /// the run `cache` holds, or from a new run when it holds none or the
    /// fragment does not fit what is left of it.
    ///
    /// Task context, on the processor that owns `cache`. The install CAS uses
    /// `AcqRel`/`Acquire` so even if multiple threads share a processor slot
    /// (for example in hosted tests or across migration), a thread that
    /// replaces another's newly installed run synchronizes with its
    /// `fragment_refs` initialization before calling `put_run_refs`.
    fn take_fragment(
        &self,
        cache: &FragmentCache,
        class: ChunkClass,
        layout: Layout,
        fill: Fill,
    ) -> Result<ArenaBuffer, DmaError> {
        let bytes = layout.size();
        let mut row = cache.row.load(Ordering::Acquire);
        while let Some(held) = RunRow::unpack(row) {
            // The run starts on a page, which `layout` is aligned within.
            let at = held.offset.next_multiple_of(layout.align());
            if at + bytes > self.run_pages * PAGE_BYTES {
                break;
            }
            debug_assert!(held.held >= 2, "a row spent the last unit of its run");
            let carved = RunRow {
                offset: at + bytes,
                held: held.held - 1,
                ..held
            };
            // Spends a unit and moves the offset. A success hands the
            // fragment one unit of a count the row held a unit of, which
            // keeps the run alive. Relaxed: nothing is published, and the
            // word's release sequence is the installing CAS's.
            match cache.row.compare_exchange_weak(
                row,
                carved.pack(),
                Ordering::Relaxed,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    let first_page = held.run * self.run_pages;
                    return Ok(self.fragment(held.slot, first_page, at, bytes, fill));
                }
                Err(now) => row = now,
            }
        }

        // No run, or the run cannot take this fragment: start a new one.
        // `row` is what the install below expects to replace.
        let (slot, first_page) = match self.find(class, self.run_pages, self.run_pages) {
            Some(run) => run,
            None => {
                // No chunk has a whole run free. A free page is all this
                // allocation needs, so it is served as a page and the row
                // keeps what it has: a fragment never fails for want of a
                // run while a page is free. Only when no page is free
                // either is the arena asked to grow, and then for a run.
                if let Some((slot, first_page)) = self.find(class, 1, 1) {
                    let page = Run {
                        first_page,
                        pages: 1,
                        fragment: false,
                    };
                    let offset = first_page * PAGE_BYTES;
                    return Ok(self.buffer(self.chunk(slot), page, offset, bytes, fill));
                }
                self.locate(class, self.run_pages, self.run_pages, bytes)?
            }
        };
        let run = first_page / self.run_pages;
        self.chunk(slot).fragment_refs[run].store(BIAS, Ordering::Relaxed);
        let first = RunRow {
            slot,
            run,
            offset: bytes,
            held: BIAS - 1,
        };
        let mut expected = row;
        let replaced = loop {
            // AcqRel / Acquire: Release publishes the starting count to
            // detachers and concurrent replacers; Acquire synchronizes with
            // any concurrent installer whose row we replace before calling
            // `put_run_refs` on it.
            match cache.row.compare_exchange(
                expected,
                first.pack(),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break expected,
                // A detach emptied the row or another thread replaced it after
                // `row` was read; retry against the new word.
                Err(now) => expected = now,
            }
        };
        // The old run's unspent units are given up now that the row has let
        // go of it. A detach that won the race already did, and the word it
        // left is the empty one.
        if let Some(old) = RunRow::unpack(replaced) {
            self.chunk(old.slot)
                .put_run_refs(old.run * self.run_pages, old.held);
        }
        Ok(self.fragment(slot, first_page, 0, bytes, fill))
    }

    /// The address a device has to issue to reach `bytes`.
    ///
    /// The whole slice has to lie inside one chunk of this arena, so a
    /// slice of the heap, of another arena's chunk, or one that runs past
    /// the end of a chunk is refused.
    pub fn device_range(&self, bytes: &[u8]) -> Result<DeviceAddress, DmaError> {
        let address = bytes.as_ptr().addr();
        let unreachable = DmaError::Unreachable {
            address,
            bytes: bytes.len(),
        };
        let Some(device) = self.map.lookup(address) else {
            return Err(unreachable);
        };
        let offset = address % self.chunk_bytes;
        if bytes.len() > self.chunk_bytes - offset {
            return Err(unreachable);
        }
        Ok(DeviceAddress::new(device + offset as u64))
    }

    /// The arena's occupancy now.
    pub fn stats(&self) -> ArenaStats {
        let slots = self.counters.slots.load(Ordering::Acquire);
        let mut stats = ArenaStats {
            chunks: 0,
            chunks_by_class: [0; ChunkClass::COUNT],
            pages: 0,
            pages_in_use: 0,
            empty_chunks: 0,
            noted_empty_chunks: 0,
            grown: self.counters.grown.load(Ordering::Relaxed),
            returned: self.counters.returned.load(Ordering::Relaxed),
        };
        for slot in 0..slots {
            let state = self.chunk(slot).state.load(Ordering::Acquire);
            if state & RETIRING != 0 {
                continue;
            }
            let in_use = (state & COUNT_MASK) as usize;
            stats.chunks += 1;
            stats.chunks_by_class[ChunkClass::of_state(state).index()] += 1;
            stats.pages += self.pages_per_chunk;
            stats.pages_in_use += in_use;
            stats.empty_chunks += usize::from(in_use == 0);
        }
        for segment in &self.segments {
            let segment = segment.load(Ordering::Acquire);
            if segment.is_null() {
                continue;
            }
            // SAFETY: the segment is live until the arena drops.
            for word in unsafe { &*segment }.empty_words() {
                stats.noted_empty_chunks += word.load(Ordering::Acquire).count_ones() as usize;
            }
        }
        stats
    }

    /// The executing processor's hint row.
    fn hint(&self, class: ChunkClass) -> &AtomicU32 {
        let processor = current_processor().id() as usize;
        let row = self.hints.get(processor).unwrap_or_else(|| {
            panic!(
                "processor {processor} has no hint row among the DMA arena's {}",
                self.hints.len()
            )
        });
        &row[class.index()]
    }

    fn chunk(&self, slot: usize) -> &Chunk {
        let (index, position) = locate(slot);
        // SAFETY: `slot` is below the published chunk count, whose Release
        // store follows the segment's, and the segment is live until the
        // arena drops.
        &unsafe { &*self.segments[index].load(Ordering::Acquire) }.chunks[position]
    }

    /// Empties every fragment row whose run has no outstanding fragment,
    /// so an idle processor's cached run does not pin its chunk.
    ///
    /// A run is idle when its count equals the units the row holds. The
    /// count cannot fall below them, and a carve changes the row, so the
    /// CAS that empties it fails if a fragment was carved since the load,
    /// and succeeds only on the word the check was made against; either
    /// way the subtraction that follows is correct for the word it won (see
    /// `Chunk::fragment_refs`). Idle runs only, so a busy processor keeps
    /// its run.
    ///
    /// Maintenance task context: `grow` is held, so the chunks of a row's
    /// run are not retired or reused while it looks at them. They cannot
    /// be anyway, a run in a row being in use.
    fn detach_idle_runs(&self, _grow: &GrowGuard<'_>) {
        for caches in self.frags.iter() {
            for cache in caches.iter() {
                let word = cache.row.load(Ordering::Acquire);
                let Some(held) = RunRow::unpack(word) else {
                    continue;
                };
                let chunk = self.chunk(held.slot);
                if chunk.fragment_refs[held.run].load(Ordering::Acquire) != held.held {
                    continue;
                }
                if cache
                    .row
                    .compare_exchange(word, RunRow::EMPTY, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
                {
                    chunk.put_run_refs(held.run * self.run_pages, held.held);
                }
            }
        }
    }

    /// Claims `pages` in `chunk`: pre-checks bitmap availability, enters the
    /// chunk, then takes the bits. A refusal after entering restores the
    /// chunk's count and wakes any allocator that raced the speculative
    /// reservation.
    fn claim(
        &self,
        chunk: &Chunk,
        class: ChunkClass,
        pages: usize,
        align_pages: usize,
    ) -> Option<usize> {
        let class_bits = class.state_bits();
        if !chunk.may_have_run(pages, align_pages, class_bits) {
            return None;
        }
        if !chunk.enter(pages, class_bits) {
            return None;
        }
        let first_page = if pages <= WORD_PAGES {
            chunk.claim_within_word(pages, align_pages)
        } else {
            let _runs = self.runs.lock();
            chunk.claim_across_words(pages, align_pages)
        };
        if first_page.is_none() {
            chunk.leave(pages);
            // A concurrent allocator may have been refused `enter` (or a word
            // transiently claimed by `claim_words`) and parked on `starved`
            // during our speculative reservation; wake it now that the
            // reservation has been rolled back.
            chunk.wake_starved();
        }
        first_page
    }

    /// A fragment of `bytes` at byte `at` of the run that starts at
    /// `first_page` of the chunk in `slot`. Zeroes the `bytes` and no more.
    fn fragment(
        &self,
        slot: usize,
        first_page: usize,
        at: usize,
        bytes: usize,
        fill: Fill,
    ) -> ArenaBuffer {
        let run = Run {
            first_page,
            pages: self.run_pages,
            fragment: true,
        };
        self.buffer(
            self.chunk(slot),
            run,
            first_page * PAGE_BYTES + at,
            bytes,
            fill,
        )
    }

    /// The buffer for `bytes` at byte `offset` of `chunk`, in `run`. A run
    /// of pages is zeroed whole; a fragment, which shares its run, is
    /// zeroed for its `bytes`.
    fn buffer(
        &self,
        chunk: &Chunk,
        run: Run,
        offset: usize,
        bytes: usize,
        fill: Fill,
    ) -> ArenaBuffer {
        let Run {
            first_page,
            pages,
            fragment,
        } = run;
        let base = chunk.base.load(Ordering::Relaxed);
        debug_assert!(
            offset + bytes <= self.chunk_bytes,
            "buffer {offset}..{} exceeds chunk size {}",
            offset + bytes,
            self.chunk_bytes
        );
        // SAFETY: `base` came from `ChunkSource::lend` with provenance over
        // `self.chunk_bytes`, and `offset <= self.chunk_bytes`.
        let ptr = unsafe { base.add(offset) };
        if fill == Fill::Zeroed {
            let zeroed = if fragment { bytes } else { pages * PAGE_BYTES };
            // SAFETY: the bitmap gave this task the run, which lies inside
            // the chunk the source lent, and a fragment's bytes are its
            // own inside it, so nothing else holds a reference to them.
            // The device may write them, which a byte write tolerates.
            unsafe { ptr.write_bytes(0, zeroed) };
        }
        ArenaBuffer {
            ptr: NonNull::new(ptr).expect("a chunk's pages are never at address zero"),
            len: bytes,
            device: DeviceAddress::new(chunk.device.load(Ordering::Relaxed) + offset as u64),
            chunk: NonNull::from(chunk),
            first_page: first_page as u32,
            pages: pages as u32,
            fragment,
        }
    }
}

impl<S: ChunkSource, D: ChunkDomain> DmaArena<S, D, Elastic> {
    /// Gives back the chunks with no page in use, keeping `retained` empty
    /// chunks of each request class, and returns how many it gave back.
    ///
    /// Walks the empty set, which every free that emptied a chunk noted
    /// in. A chunk an allocation entered since is skipped: its next free
    /// notes it again. A retained chunk is noted again for the next pass.
    /// [`ChunkClass::Resident`] chunks never retire. Only an [`Elastic`]
    /// arena has this, so a disk arena cannot be shrunk.
    ///
    /// A retired chunk leaves in this order: its chunk map entry, so no new
    /// buffer resolves in it; the domain's unmap; the source's take-back.
    /// A domain that refuses the unmap keeps the chunk, which the device
    /// may still reach, and the arena never gives it back.
    ///
    /// First it detaches the fragment rows whose run has no outstanding
    /// fragment, which frees those runs and notes their chunks.
    ///
    /// Maintenance task context; waits for the `grow` lock.
    pub async fn retire_empty(&self, retained: usize) -> usize {
        let mut grow = self.lock_grow().await;
        // Before the walk, so a run this frees notes its chunk in time.
        self.detach_idle_runs(&grow);
        let mut kept = [0_usize; ChunkClass::COUNT];
        let mut retired = 0;
        for (index, segment) in self.segments.iter().enumerate() {
            let segment = segment.load(Ordering::Acquire);
            if segment.is_null() {
                continue;
            }
            // SAFETY: the segment is live until the arena drops.
            let segment = unsafe { &*segment };
            for (word_index, word) in segment.empty_words().iter().enumerate() {
                let mut noted = word.swap(0, Ordering::AcqRel);
                while noted != 0 {
                    let position = word_index * WORD_PAGES + noted.trailing_zeros() as usize;
                    noted &= noted - 1;
                    let chunk = &segment.chunks[position];
                    let slot = FIRST_SEGMENT_CHUNKS * ((1 << index) - 1) + position;
                    if self.retire(&mut grow, chunk, slot, retained, &mut kept) {
                        retired += 1;
                    }
                }
            }
        }
        retired
    }

    /// Retries the growth an allocation was refused, one chunk for each
    /// class whose `refused` bit is set, and says whether a lend stayed
    /// refused.
    ///
    /// A bit is cleared before its retry, so a refusal that lands during
    /// the retry sets it again; a retry the source refuses sets it again
    /// too, without waking anyone, because the caller learns it from the
    /// answer and parks on the source. A domain that refuses the map is
    /// logged and its bit stays clear: no retry changes that answer.
    ///
    /// Maintenance task context; waits for the `grow` lock.
    async fn grow_refused(&self) -> bool {
        if self.refused.load(Ordering::Acquire) == 0 {
            return false;
        }
        let mut grow = self.lock_grow().await;
        let bits = self.refused.swap(0, Ordering::AcqRel);
        let mut stayed = false;
        for class in ChunkClass::ALL {
            let bit = 1 << class.index();
            if bits & bit == 0 {
                continue;
            }
            match self.grow_one(&mut grow, class) {
                Ok(_) => {}
                Err(GrowError::Refused) => {
                    self.refused.fetch_or(bit, Ordering::Release);
                    stayed = true;
                }
                Err(GrowError::Domain(error)) => tracing::error!(
                    ?class,
                    %error,
                    "a DMA domain refused to map a chunk the arena retried for"
                ),
            }
        }
        stayed
    }

    /// Retires the chunk `chunk` of slot `slot` when it is empty and past
    /// the retained count of its class. Whether it did.
    fn retire(
        &self,
        grow: &mut GrowGuard<'_>,
        chunk: &Chunk,
        slot: usize,
        retained: usize,
        kept: &mut [usize; ChunkClass::COUNT],
    ) -> bool {
        let mut state = chunk.state.load(Ordering::Acquire);
        let class = ChunkClass::of_state(state);
        if state & RETIRING != 0 || class == ChunkClass::Resident || state & COUNT_MASK != 0 {
            return false;
        }
        if kept[class.index()] < retained {
            kept[class.index()] += 1;
            chunk.note_empty();
            return false;
        }
        // An allocation that entered since the load makes this fail, and
        // the free that empties the chunk again notes it again. A concurrent
        // finishing-free decrement only changes `FINISHING_MASK`, so retry on
        // that.
        loop {
            match chunk.state.compare_exchange_weak(
                state,
                state | RETIRING,
                Ordering::Acquire,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(now) => {
                    if now & (RETIRING | CLASS_MASK | COUNT_MASK) != class.state_bits() {
                        return false;
                    }
                    state = now;
                }
            }
        }
        let base = NonNull::new(chunk.base.load(Ordering::Relaxed))
            .expect("published chunk has a non-null base pointer");
        let device = DeviceAddress::new(chunk.device.load(Ordering::Relaxed));
        self.map.remove(grow, base.addr().get());
        let lent = LentChunk::new(base, self.chunk_bytes);
        if let Err(error) = self.domain.unmap(lent, device) {
            tracing::error!(
                chunk = format_args!("{:#x}", lent.start()),
                %error,
                "a DMA domain refused to unmap a retired chunk; the arena keeps it"
            );
            return false;
        }
        self.source.take_back(lent);
        grow.retired_slots.push(slot as u32);
        self.counters.returned.fetch_add(1, Ordering::Relaxed);
        true
    }
}

/// The elastic arenas that share one chunk source, and what the
/// maintenance pass does for them.
///
/// Built mutably on the bootstrap processor, one arena per device, and then
/// moved into the maintenance task: one owner, no lock. An arena is shared
/// with its driver through the `Arc` it returns.
pub struct DmaArenas<S: ChunkSource + Clone, D: ChunkDomain> {
    source: S,
    demand: Arc<GrowthDemand>,
    arenas: Vec<Arc<DmaArena<S, D, Elastic>>>,
}

impl<S: ChunkSource + Clone, D: ChunkDomain> DmaArenas<S, D> {
    pub fn new(source: S) -> Self {
        Self {
            source,
            demand: Arc::new(GrowthDemand::new()),
            arenas: Vec::new(),
        }
    }

    /// The chunk source these arenas draw from and return to.
    pub fn source(&self) -> &S {
        &self.source
    }

    /// Builds and registers an elastic arena of `chunk_bytes` chunks for
    /// `processors` processors. Bring-up only.
    pub fn arena(
        &mut self,
        domain: D,
        chunk_bytes: usize,
        processors: usize,
    ) -> Arc<DmaArena<S, D, Elastic>> {
        let arena = Arc::new(DmaArena::new(
            self.source.clone(),
            domain,
            Elastic::new(self.demand.clone()),
            chunk_bytes,
            processors,
        ));
        self.arenas.push(arena.clone());
        arena
    }

    /// Samples the demand signal, which an allocation refused a chunk
    /// raises after it set its arena's `refused` bit.
    ///
    /// The maintenance pass takes it before [`DmaArenas::grow_refused`]
    /// reads the bits, so a refusal that lands after the read moves the
    /// signal past the mark.
    pub fn demand_mark(&self) -> ProgressMark {
        self.demand.kick.mark()
    }

    /// Resolves once an allocation was refused a chunk after `mark`.
    pub fn demand_changed(&self, mark: ProgressMark) -> impl Future<Output = ()> + Send + '_ {
        self.demand.kick.changed(mark)
    }

    /// Every arena's [`DmaArena::retire_empty`], one after another. Returns
    /// the chunks given back.
    pub async fn retire_empty(&self, retained: usize) -> usize {
        let mut retired = 0;
        for arena in &self.arenas {
            retired += arena.retire_empty(retained).await;
        }
        retired
    }

    /// Retries the growth refused allocations left undone.
    ///
    /// Marks the source wanted first, so a chunk that comes back after this
    /// call moves the source's return signal past the mark the answer
    /// carries; then, for each arena, one growth of each class whose
    /// `refused` bit is set, under that arena's `grow`. `Some(mark)` when a
    /// lend stayed refused: the caller parks on
    /// [`ChunkSource::chunk_returned`] with it. Each retry is the test the
    /// mark was armed before.
    ///
    /// Maintenance task context.
    pub async fn grow_refused(&self) -> Option<ProgressMark> {
        let mark = self.source.want_chunk();
        let mut stayed = false;
        for arena in &self.arenas {
            stayed |= arena.grow_refused().await;
        }
        stayed.then_some(mark)
    }
}

impl<S: ChunkSource, D: ChunkDomain, G: ChunkGrowth> Drop for DmaArena<S, D, G> {
    /// Unmaps every live chunk and gives it back to the source.
    ///
    /// A page still live means a driver outlived its device's memory, and
    /// the device may be writing it: the arena panics. It leaks its chunk
    /// table and waiter block first, so the buffers that outlive the panic
    /// still free into valid headers, and it gives no chunk back. A retired
    /// chunk is already back and is skipped.
    fn drop(&mut self) {
        let slots = atomic_usize_get_mut(&mut self.counters.slots);
        // A cached run is not a live page: the rows let go of theirs, which
        // frees the runs that have no outstanding fragment.
        for cache in self.frags.iter().flat_map(|caches| caches.iter()) {
            let word = cache.row.swap(RunRow::EMPTY, Ordering::Acquire);
            if let Some(held) = RunRow::unpack(word) {
                self.chunk(held.slot)
                    .put_run_refs(held.run * self.run_pages, held.held);
            }
        }
        let mut live_pages = 0;
        let mut live_chunks = 0;
        for slot in 0..slots {
            let in_use = self.chunk(slot).pages_in_use();
            live_pages += in_use;
            live_chunks += usize::from(in_use != 0);
        }
        assert!(
            live_pages == 0,
            "a DMA arena was dropped with {live_pages} live pages in {live_chunks} of its \
             {slots} chunks"
        );
        // Drain any `ArenaBuffer::drop` that already decremented `count` to
        // zero and is still executing `note_empty` / `wake_starved`, so no
        // segment or waiter block is freed while in use.
        for slot in 0..slots {
            let chunk = self.chunk(slot);
            while chunk.state.load(Ordering::Acquire) & FINISHING_MASK != 0 {
                spin_loop_hint();
            }
        }
        for slot in 0..slots {
            let chunk = self.chunk(slot);
            if chunk.state.load(Ordering::Relaxed) & RETIRING != 0 {
                continue;
            }
            let base = NonNull::new(chunk.base.load(Ordering::Relaxed))
                .expect("live chunk has a non-null base pointer");
            let lent = LentChunk::new(base, self.chunk_bytes);
            let device = DeviceAddress::new(chunk.device.load(Ordering::Relaxed));
            match self.domain.unmap(lent, device) {
                Ok(()) => self.source.take_back(lent),
                Err(error) => tracing::error!(
                    chunk = format_args!("{:#x}", lent.start()),
                    %error,
                    "a DMA domain refused to unmap a chunk of a dropped arena; it is not given back"
                ),
            }
        }
        for segment in &mut self.segments {
            let segment = atomic_ptr_get_mut(segment);
            if !segment.is_null() {
                // SAFETY: the pointer came from `Box::into_raw` in
                // `publish`, and no page or finishing free is live, so no
                // header is read again.
                drop(unsafe { Box::from_raw(segment) });
            }
        }
        // SAFETY: `self.waiters` came from `Box::into_raw` in `DmaArena::new`,
        // and all live pages and finishing frees have drained.
        drop(unsafe { Box::from_raw(self.waiters.as_ptr()) });
    }
}

/// Pages a driver holds, or a fragment of a run of them. Dropping it frees
/// them, or gives its share of the run back.
///
/// The drop reaches only the atomics of the buffer's chunk and the arena's
/// space waiters, so it takes no lock and is safe from an interrupt handler
/// on any processor. It raises the space signal only while an allocator is
/// starved.
pub struct ArenaBuffer {
    ptr: NonNull<u8>,
    len: usize,
    device: DeviceAddress,
    chunk: NonNull<Chunk>,
    /// The first page of the buffer's run, which a fragment shares.
    first_page: u32,
    pages: u32,
    /// The buffer is one fragment of its run, not the run: its drop
    /// subtracts from the run's count instead of freeing the pages.
    fragment: bool,
}

// SAFETY: the buffer owns its pages exclusively, and its chunk header is
// reached only through atomics.
unsafe impl Send for ArenaBuffer {}
// SAFETY: a shared reference exposes the bytes as `&[u8]` only.
unsafe impl Sync for ArenaBuffer {}

impl DmaBuffer for ArenaBuffer {
    fn device_address(&self) -> DeviceAddress {
        self.device
    }

    fn as_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    fn len(&self) -> usize {
        self.len
    }
}

impl AsRef<[u8]> for ArenaBuffer {
    fn as_ref(&self) -> &[u8] {
        // SAFETY: the buffer owns `len` initialized bytes of its run.
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl AsMut<[u8]> for ArenaBuffer {
    fn as_mut(&mut self) -> &mut [u8] {
        // SAFETY: the buffer owns `len` initialized bytes of its run, and
        // `&mut self` guarantees exclusive CPU access.
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl fmt::Debug for ArenaBuffer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ArenaBuffer")
            .field("len", &self.len)
            .field("device", &self.device)
            .field("first_page", &self.first_page)
            .field("pages", &self.pages)
            .finish()
    }
}

impl Drop for ArenaBuffer {
    fn drop(&mut self) {
        if self.fragment {
            // SAFETY: the arena keeps its chunk headers alive for as long as a
            // fragment is live (panicking and leaking otherwise), and this
            // fragment owns one unit in `fragment_refs`.
            unsafe { Chunk::drop_fragment(self.chunk, self.first_page as usize) };
        } else {
            // SAFETY: the arena keeps its chunk headers alive for as long as a
            // page is live (panicking and leaking otherwise), and this buffer
            // owns `first_page..first_page + pages` in `chunk`.
            unsafe { Chunk::drop_pages(self.chunk, self.first_page as usize, self.pages as usize) };
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests;
