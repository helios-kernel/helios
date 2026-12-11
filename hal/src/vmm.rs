//! Virtual address-space contract.
//!
//! The kernel and user address regions share a single virtual address
//! space today: kernel text and data are statically mapped at boot, MMIO
//! is direct-mapped, and user memory lives in a high virtual window
//! managed dynamically. Higher layers enforce their own
//! isolation above this page-table contract, so a per-user ASID is
//! intentionally not part of this contract.
//!
//! # Reservation / commit model
//!
//! The trait mirrors the same two-step reserve/commit model exposed by
//! conventional virtual-memory APIs:
//!
//! 1. `reserve(size)` carves out a contiguous virtual range with no
//!    physical backing. Accessing a reserved-but-uncommitted page
//!    faults; the backend's fault entry decides whether the page is
//!    swapped out (see [`AddressSpace::swapped_token`]) or the fault
//!    belongs to the runtime above.
//! 2. `commit(range, flags)` materialises physical frames behind a
//!    sub-range and grants the requested permissions.
//! 3. `decommit(range)` releases the physical frames; the virtual range
//!    stays reserved and faulting again triggers re-commit.
//! 4. `release(range)` drops the reservation entirely.
//!
//! The AS owns its physical-frame source and never exposes raw frames
//! to callers, so the OOM killer / supervisor can release a victim's
//! whole reservation in one call without bookkeeping leaks.
//!
//! # Demand-commit regions
//!
//! A consumer that cannot afford to commit a whole reservation up
//! front, and cannot take a fault through the ordinary locked path
//! either, asks for a *demand-commit region*:
//! [`AddressSpace::prepare_demand_commit`] records the range and builds
//! every page-table level above the leaves, and
//! [`AddressSpace::commit_demand_page`] then maps one page from fault
//! context with no lock and no shootdown, because a page going from
//! unmapped to mapped is one no processor can have cached.
//! [`AddressSpace::end_demand_commit`] gives the region back, skipping
//! the pages nothing ever faulted on.
//!
//! # SMP contract
//!
//! All methods take `&self` and are safe to call from any processor.
//! Mutating operations hold a per-AS spinlock over the page-table walk,
//! then issue a TLB shootdown IPI to every other configured processor
//! before returning. After a call returns, no processor has a stale TLB
//! entry for the affected range.
//!
//! `translate` is lock-free; the answer is a snapshot.

use alloc::vec::Vec;
use bitflags::bitflags;
use core::future::Future;
use core::num::{NonZeroU32, NonZeroU64};
use core::ptr::NonNull;

use thiserror::Error;

use crate::device::{DeviceRegion, DmaPlacement};
use crate::dma::{BufError, BufResult};
use crate::iommu::PhysicalRange;
use crate::pmm::PhysFrame;

/// Virtual address. No alignment guarantees; ranges check
/// [`VirtRange::is_page_aligned`] where required.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VirtAddr(usize);

impl VirtAddr {
    pub const fn new(addr: usize) -> Self {
        Self(addr)
    }

    pub const fn raw(self) -> usize {
        self.0
    }

    pub const fn is_page_aligned(self) -> bool {
        self.0.is_multiple_of(PhysFrame::SIZE)
    }

    pub const fn page_floor(self) -> Self {
        Self(self.0 & !(PhysFrame::SIZE - 1))
    }

    pub const fn saturating_add(self, bytes: usize) -> Self {
        Self(self.0.saturating_add(bytes))
    }
}

/// Half-open virtual range `[start, start + byte_len)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtRange {
    pub start: VirtAddr,
    pub byte_len: usize,
}

impl VirtRange {
    pub const fn new(start: VirtAddr, byte_len: usize) -> Self {
        Self { start, byte_len }
    }

    pub const fn end(self) -> VirtAddr {
        self.start.saturating_add(self.byte_len)
    }

    pub const fn frame_count(self) -> usize {
        self.byte_len.div_ceil(PhysFrame::SIZE)
    }

    pub const fn is_page_aligned(self) -> bool {
        self.start.is_page_aligned() && self.byte_len.is_multiple_of(PhysFrame::SIZE)
    }

    pub fn contains(self, addr: VirtAddr) -> bool {
        addr.raw() >= self.start.raw() && addr.raw() < self.end().raw()
    }

    /// Whether every address of `other` lies inside this range.
    pub fn encloses(self, other: VirtRange) -> bool {
        other.start.raw() >= self.start.raw() && other.end().raw() <= self.end().raw()
    }

    /// The first address of this range inside each `span`-aligned block
    /// the range touches: `start` itself, then every block boundary
    /// below `end`.
    ///
    /// A page-table level covers a power-of-two span, so this is how a
    /// caller visits every leaf table under a range once, instead of
    /// walking down to it from every page. `span` is a power of two.
    pub fn block_starts(self, span: usize) -> impl Iterator<Item = VirtAddr> {
        assert!(
            span.is_power_of_two(),
            "a block span is a power of two, not {span}"
        );
        let end = self.end().raw();
        let first = self.start.raw();
        let next_block = (first | (span - 1)).checked_add(1).unwrap_or(end);
        core::iter::once(first)
            .chain((next_block..end).step_by(span))
            .take_while(move |addr| *addr < end)
            .map(VirtAddr::new)
    }
}

bitflags! {
    /// Permission flags for committed pages. Reserved-only pages have
    /// no flags (they always fault on access).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct PageFlags: u32 {
        const READ    = 1 << 0;
        const WRITE   = 1 << 1;
        const EXECUTE = 1 << 2;
        /// The mapping is tag-capable: the memory it shows carries
        /// allocation tags ([`crate::tagging`]). A backend that cannot map
        /// tag-capable memory on the executing processor refuses the flag
        /// with [`AddressSpaceError::InvalidFlags`].
        const TAGGED  = 1 << 3;
    }
}

/// Outcome of [`AddressSpace::translate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Translation {
    /// Page is committed and accessible with the listed flags.
    Committed { frame: PhysFrame, flags: PageFlags },
    /// Page is in a reservation but no physical backing is mapped.
    /// Access would fault and route to the page-fault handler.
    Reserved,
    /// Page is not in any reservation owned by this address space.
    Unmapped,
}

/// Failures from [`AddressSpace`] mutating operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum AddressSpaceError {
    #[error("range is not page-aligned")]
    Misaligned,
    #[error("range is empty")]
    EmptyRange,
    #[error("reservation overlaps an existing one")]
    Overlap,
    #[error("range is not within an existing reservation")]
    NotReserved,
    #[error("range is reserved but not committed")]
    NotCommitted,
    #[error("backing physical-frame pool is exhausted")]
    OutOfFrames,
    #[error("page-table backing storage is exhausted")]
    PageTableExhausted,
    #[error("requested flag combination is invalid for this architecture")]
    InvalidFlags,
    #[error("this address space cannot swap pages out")]
    SwapUnsupported,
    #[error("page is not swapped out")]
    NotSwapped,
    #[error("the page's swap entry carries a different token than the caller expected")]
    SwapTokenChanged,
    #[error("page buffer is not exactly one frame")]
    BadPageBuffer,
    #[error("this address space cannot map device memory")]
    DeviceMappingUnsupported,
    #[error("this address space cannot substitute the backing of committed memory")]
    SubstitutionUnsupported,
    #[error("the range already shows a run or a device region")]
    Substituted,
    #[error("the range is not a substituted range")]
    NotSubstituted,
    #[error("this address space cannot host demand-commit regions")]
    DemandCommitUnsupported,
    #[error("the page is not inside a prepared demand-commit region")]
    NotDemandCommit,
    #[error("this address space cannot create or map copy-on-write images")]
    CowUnsupported,
    #[error("copy-on-write image handle is not live")]
    InvalidCowImage,
    #[error("range length does not match the copy-on-write image")]
    CowImageLengthMismatch,
}

/// Opaque handle to a reference-counted copy-on-write frame image owned by
/// an [`AddressSpace`].
///
/// The image holds an immutable sequence of physical frames initialised from
/// caller-supplied bytes. Mapping it into one or more reservations shares
/// those frames read-only until a store faults on a page, at which point the
/// address space allocates a private writable copy for that page alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CowImageId(NonZeroU64);

impl CowImageId {
    pub const fn new(raw: u64) -> Option<Self> {
        match NonZeroU64::new(raw) {
            Some(raw) => Some(Self(raw)),
            None => None,
        }
    }

    pub const fn raw(self) -> u64 {
        self.0.get()
    }
}

/// Identity of one swapped-out page's backing store.
///
/// The token is deliberately narrow: an address space keeps it in the
/// spare bits of the not-present page-table entry that replaces the
/// page, so the page table itself is the swap map and no side table has
/// to be consulted from trap context. Zero is not a valid token, which
/// keeps an all-zero descriptor meaning "nothing was ever here".
///
/// The value is an index into whatever the kernel's swap map holds; the
/// [`SwapBackend`]'s own token type never reaches the page table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SwapToken(NonZeroU32);

impl SwapToken {
    /// Bits an address space must be able to store to carry a token.
    pub const BITS: u32 = u32::BITS;

    pub const fn new(raw: u32) -> Option<Self> {
        match NonZeroU32::new(raw) {
            Some(raw) => Some(Self(raw)),
            None => None,
        }
    }

    pub const fn raw(self) -> u32 {
        self.0.get()
    }
}

/// A committed page detached from an [`AddressSpace`] for swap-out.
///
/// The page's leaf already holds [`Self::token`] and every processor has
/// dropped its translation, so no store can reach the frame any more. The
/// frame stays allocated until the caller either reads its bytes and hands
/// it back to the address space's pool ([`AddressSpace::free_detached_page`])
/// or remaps that same frame back without allocating a new one
/// ([`AddressSpace::put_back_page`]).
#[must_use = "a detached page holds an allocated frame; free it or put it back"]
#[derive(Debug)]
pub struct DetachedPage {
    addr: VirtAddr,
    token: SwapToken,
    flags: PageFlags,
    frame: NonNull<u8>,
}

// SAFETY: A `DetachedPage` exclusively owns a kernel-mapped `PhysFrame::SIZE`-byte
// frame whose user translations have already been removed and shot down on every
// processor. Moving ownership across processors is sound; freeing returns the
// frame to its owning node from any processor.
unsafe impl Send for DetachedPage {}

impl DetachedPage {
    /// Wraps a detached page's still-allocated frame.
    ///
    /// # Safety
    ///
    /// `frame` must point to an exclusively owned, readable, kernel-mapped
    /// `PhysFrame::SIZE`-byte frame whose user translations have been removed
    /// and shot down on every processor, and must remain valid until consumed
    /// via [`Self::into_frame`] by the owning [`AddressSpace`].
    pub const unsafe fn new(
        addr: VirtAddr,
        token: SwapToken,
        flags: PageFlags,
        frame: NonNull<u8>,
    ) -> Self {
        Self {
            addr,
            token,
            flags,
            frame,
        }
    }

    pub const fn addr(&self) -> VirtAddr {
        self.addr
    }

    pub const fn token(&self) -> SwapToken {
        self.token
    }

    pub const fn flags(&self) -> PageFlags {
        self.flags
    }

    /// The page's bytes, read directly from its still-allocated frame.
    pub fn bytes(&self) -> &[u8] {
        // SAFETY: `Self::new` requires `self.frame` to point to an
        // exclusively owned, readable `PhysFrame::SIZE`-byte frame valid for
        // the lifetime of `self`.
        unsafe { core::slice::from_raw_parts(self.frame.as_ptr(), PhysFrame::SIZE) }
    }

    /// The kernel alias of the still-allocated frame.
    pub const fn frame(&self) -> NonNull<u8> {
        self.frame
    }

    /// Consumes this handle and returns the kernel alias of its frame.
    pub const fn into_frame(self) -> NonNull<u8> {
        self.frame
    }
}

/// Failure from [`AddressSpace::put_back_page`], returning ownership of the
/// [`DetachedPage`] so the caller can recover its bytes or free its frame.
#[derive(Debug, Error)]
#[error("{error}")]
pub struct PutBackError {
    pub page: DetachedPage,
    #[source]
    pub error: AddressSpaceError,
}

/// How recently the hardware saw a committed page, as reported by
/// [`AddressSpace::scan_committed_pages`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageAge {
    /// The access flag was set: something touched the page since the
    /// last scan. Architectures with no access flag report every page
    /// this way, which stops aging from ranking pages it cannot rank.
    Hot,
    /// The access flag was clear across a whole scan interval.
    Cold,
}

/// Backend that can store decommitted user memory away from RAM and
/// reinstate it on demand. Implementations exist on top of any
/// persistent block-device-shaped resource: virtio-blk for the live
/// kernel, host files for `hosted/`, ramdisks for tests. The kernel's
/// page-fault path routes through this trait when the faulting address
/// carries a [`SwapToken`].
pub trait SwapBackend: Send + Sync + 'static {
    /// Token returned from a successful `swap_out`; opaque to
    /// callers, owned by the implementation. Backing the same range
    /// in again uses the token to find the data.
    type Token: Copy + Send + Sync + 'static;

    /// Reasons a swap operation can fail.
    type Error: core::fmt::Display + core::fmt::Debug + Send + Sync + 'static;

    /// Memory a page is staged in on its way to and from the storage:
    /// plain kernel memory. A backend on a device copies it through memory
    /// of the device's own when it transfers it, so the device never
    /// reaches the buffer.
    type Buffer: AsRef<[u8]> + AsMut<[u8]> + Send + Sync + 'static;

    /// Allocates a zeroed staging buffer of plain kernel memory, able to
    /// hold `bytes` bytes. It refuses a length the storage cannot
    /// transfer.
    ///
    /// The buffer may be longer than `bytes` when the storage transfers in
    /// whole units: the caller uses the first `bytes` bytes and the
    /// backend stores and restores the whole buffer.
    fn buffer(&self, bytes: usize) -> Result<Self::Buffer, Self::Error>;

    /// Persist `page` away from RAM and return a token that can
    /// later resurrect it via `swap_in`, together with `page`. The
    /// implementation owns the lifecycle of the storage and decides
    /// eviction order on its own.
    ///
    /// The page is the request's until the storage has finished with it
    /// (see [`crate::dma`]'s "Buffers a request owns"), so a backend on a
    /// device keeps it while the device reads it, whatever happens to
    /// this future.
    ///
    /// A `swap_out` dropped before it resolves hands out no token, so
    /// the storage it allocated stays the implementation's to reclaim:
    /// it gives the storage back once no write the dropped call issued
    /// can still land there, and never hands it to another page before.
    fn swap_out(
        &self,
        page: Self::Buffer,
    ) -> impl Future<Output = BufResult<Self::Token, Self::Buffer, Self::Error>> + Send + '_;

    /// Restore previously swapped-out bytes into `page` and hand it
    /// back. After this returns successfully, the token is no longer
    /// valid (the storage may be reclaimed) and must not be passed to
    /// [`Self::release`]. Owned the way `swap_out`'s page is.
    ///
    /// Only a successful `swap_in` consumes the token. One that fails,
    /// or is dropped before it resolves, leaves the token valid and its
    /// storage intact: the caller still holds the token, so retrying or
    /// releasing it later neither loses the page's only copy nor frees
    /// storage that has gone to another page.
    fn swap_in(
        &self,
        token: Self::Token,
        page: Self::Buffer,
    ) -> impl Future<Output = BufResult<(), Self::Buffer, Self::Error>> + Send + '_;

    /// Discard the storage behind `token` without reading it back.
    ///
    /// This is the path an instance's death takes: the pages it had
    /// swapped out are never coming back, and holding their extents
    /// would leak the swap device one dead instance at a time.
    ///
    /// A token is released at most once, and never after a successful
    /// `swap_in` consumed it: its storage may already belong to another
    /// page, so an implementation does not check for this and a caller
    /// serialises a fault against a teardown of the same page.
    fn release<'a>(&'a self, token: Self::Token) -> impl Future<Output = ()> + Send + 'a;

    /// Largest byte count a single [`Self::swap_in_contiguous`] read may carry,
    /// or `0` when this backend does not support multi-extent cluster reads.
    fn max_cluster_read_bytes(&self) -> usize {
        0
    }

    /// Whether `later` occupies storage immediately following `earlier` with no
    /// gap or padding, so both can be read in one [`Self::swap_in_contiguous`]
    /// transfer.
    fn are_contiguous(&self, _earlier: Self::Token, _later: Self::Token) -> bool {
        false
    }

    /// Restore a non-empty contiguous run of extents (`tokens`) in a single
    /// transfer into `buf` and free every extent on success.
    ///
    /// Callers pass `tokens` whose consecutive pairs satisfy
    /// [`Self::are_contiguous`] and a `buf` whose length equals the sum of
    /// their stored buffer lengths. On failure or drop before completion, none
    /// of `tokens` are consumed or released.
    fn swap_in_contiguous<'a>(
        &'a self,
        tokens: &'a [Self::Token],
        buf: Self::Buffer,
    ) -> impl Future<Output = BufResult<(), Self::Buffer, Self::Error>> + Send + 'a {
        async move {
            assert_eq!(
                tokens.len(),
                1,
                "default SwapBackend::swap_in_contiguous only accepts a single token"
            );
            self.swap_in(tokens[0], buf).await
        }
    }
}

/// Sentinel `SwapBackend` impl for kernels that do not yet expose a
/// persistent swap surface. Every operation reports
/// [`NoSwapError`]; callers should short-circuit to the OOM
/// killer instead. Provided so kernel code can be generic over a
/// `SwapBackend` even before virtio-blk swap lands.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoSwap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("swap backend is not configured on this platform")]
pub struct NoSwapError;

impl SwapBackend for NoSwap {
    type Token = ();
    type Error = NoSwapError;
    type Buffer = [u8; 0];

    fn buffer(&self, _bytes: usize) -> Result<Self::Buffer, Self::Error> {
        Err(NoSwapError)
    }

    async fn swap_out(
        &self,
        page: Self::Buffer,
    ) -> BufResult<Self::Token, Self::Buffer, Self::Error> {
        Err(BufError::returned(NoSwapError, page))
    }

    async fn swap_in(
        &self,
        _token: Self::Token,
        page: Self::Buffer,
    ) -> BufResult<(), Self::Buffer, Self::Error> {
        Err(BufError::returned(NoSwapError, page))
    }

    async fn release(&self, _token: Self::Token) {}
}

/// Per-platform virtual address space. See module docs for semantics.
pub trait AddressSpace: Send + Sync + 'static {
    /// Carve out a fresh reservation of `byte_len` bytes. Pages in the
    /// returned range are inaccessible until [`Self::commit`] runs.
    /// The implementation picks the virtual address; callers should not
    /// assume anything about its location.
    fn reserve(&self, byte_len: usize) -> Result<VirtRange, AddressSpaceError>;

    /// Drop a reservation. Any committed pages inside are decommitted
    /// first, returning their frames to the AS-internal pool.
    fn release(&self, virt: VirtRange) -> Result<(), AddressSpaceError>;

    /// Materialise physical backing for `virt` (which must be a
    /// sub-range of an existing reservation) with the requested flags.
    fn commit(&self, virt: VirtRange, flags: PageFlags) -> Result<(), AddressSpaceError>;

    /// Release the physical backing for `virt` while keeping the
    /// reservation intact. Subsequent accesses fault into the
    /// page-fault handler.
    fn decommit(&self, virt: VirtRange) -> Result<(), AddressSpaceError>;

    /// Change permissions on already-committed pages. No frame churn.
    fn protect(&self, virt: VirtRange, flags: PageFlags) -> Result<(), AddressSpaceError>;

    /// Take a physically contiguous run of `bytes` from this address
    /// space's frame source, zeroed, and map it nowhere.
    ///
    /// This is memory with no address of its own: what a device is told
    /// to read and what [`Self::substitute_memory`] shows an owner. It
    /// is one allocation and lives until [`Self::free_run`] is handed
    /// the same range and alignment, however many times it was mapped
    /// and unmapped in between.
    ///
    /// `placement` bounds the allocation: the run starts on the device's
    /// required alignment and no byte of it sits above the device's
    /// highest reachable address. A run the pool can produce but the
    /// placement refuses is given back before the call reports
    /// [`AddressSpaceError::OutOfFrames`].
    ///
    /// Lock-free with respect to the page tables: no translation
    /// changes, so there is nothing to shoot down.
    fn allocate_run(
        &self,
        _bytes: usize,
        _placement: DmaPlacement,
    ) -> Result<PhysicalRange, AddressSpaceError> {
        Err(AddressSpaceError::SubstitutionUnsupported)
    }

    /// Give back a run [`Self::allocate_run`] produced.
    ///
    /// `align` is the placement alignment it was made with: a contiguous
    /// run is a single allocation, and the allocator is owed the layout
    /// it produced. The caller has already ended every substitution that
    /// showed the run and told every device to stop reading it; this
    /// call does not look for either.
    fn free_run(&self, _run: PhysicalRange, _align: u64) -> Result<(), AddressSpaceError> {
        Err(AddressSpaceError::SubstitutionUnsupported)
    }

    /// Show `physical` at `virt` in place of the pages that are there.
    ///
    /// Every page of `virt` is anonymous memory of an existing
    /// reservation that is committed or swapped out, and `virt` is
    /// exactly as long as `physical`. A program's buffer is ordinary
    /// memory the swap policy may have evicted, so a swapped-out page
    /// is substituted like a resident one: its contents are discarded,
    /// its swap token is given back as a commit over it would, and it
    /// ends up shown like the rest. Every resident page's own frame goes
    /// back to this address space's pool and the leaf entries are
    /// rewritten to the
    /// run's, with ordinary memory attributes — cacheable, coherent
    /// between processors — because the bytes are memory and not a
    /// register file. Nothing is allocated and nothing is charged: the
    /// run belongs to whoever called [`Self::allocate_run`].
    ///
    /// The caller is the one task that runs the range's owner, and
    /// nothing else is reading the range while the call runs: a
    /// backend is free to take each leaf through an invalid entry on
    /// the way, which is what an architecture with a
    /// break-before-make rule requires. Per the SMP contract every
    /// other processor that has run in the space is shot down before
    /// the old frames are reusable and before the call returns.
    ///
    /// The range stays part of its reservation's committed extent for
    /// every other purpose — a later [`Self::protect`] over it applies,
    /// and it is skipped, not refused, by a scan for pages to swap out.
    ///
    /// Fails with [`AddressSpaceError::NotCommitted`] when any page of
    /// `virt` is neither committed nor swapped out, and with
    /// [`AddressSpaceError::Substituted`] when any page of it already
    /// shows something else; in both cases nothing has changed.
    fn substitute_memory(
        &self,
        _virt: VirtRange,
        _physical: PhysicalRange,
        _flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        Err(AddressSpaceError::SubstitutionUnsupported)
    }

    /// Show `region`'s physical bytes at `virt` in place of the pages
    /// that are there.
    ///
    /// Everything [`Self::substitute_memory`] says holds, except the
    /// attributes: the leaf entries carry the region's own — a
    /// [`MemoryKind::Device`](crate::device::MemoryKind::Device) range
    /// is mapped so that accesses reach the device unmerged,
    /// unspeculated and in program order, a
    /// [`MemoryKind::WriteCombining`](crate::device::MemoryKind::WriteCombining)
    /// one with the architecture's write-combining type, and a region
    /// that is not writable is mapped read-only.
    ///
    /// A backend that cannot express device memory in its page tables
    /// reports [`AddressSpaceError::DeviceMappingUnsupported`] rather
    /// than mapping the range as ordinary memory.
    fn substitute_device(
        &self,
        _virt: VirtRange,
        _region: DeviceRegion,
    ) -> Result<(), AddressSpaceError> {
        Err(AddressSpaceError::DeviceMappingUnsupported)
    }

    /// End a substitution and put anonymous zeroed memory back at
    /// `virt`, with the permissions the range had before it.
    ///
    /// Every page of `virt` is substituted. Fresh frames come from this
    /// address space's pool, are zeroed through the kernel's own view
    /// of them, and replace the substituted leaves under the lock, on
    /// the same terms as the substitution: the caller is the owner's
    /// one task, and the shootdown is done before the call returns.
    /// What had been shown there is
    /// untouched: a run is freed by [`Self::free_run`], and a device
    /// region was never anyone's to free.
    ///
    /// Fails with [`AddressSpaceError::OutOfFrames`] when the pool
    /// cannot refill the range, leaving the substitution in place, and
    /// with [`AddressSpaceError::NotSubstituted`] when `virt` is not a
    /// substituted range.
    fn restore(&self, _virt: VirtRange) -> Result<(), AddressSpaceError> {
        Err(AddressSpaceError::SubstitutionUnsupported)
    }

    /// End a substitution and leave `virt` reserved and uncommitted.
    ///
    /// This is the path a dying owner takes: nothing will read the range
    /// again, so nothing is allocated to refill it and the call cannot
    /// fail for want of memory. The shootdown happens before the call
    /// returns, so the owner has provably lost its last path to the
    /// bytes by the time the kernel reports them released. Afterwards
    /// the range is an ordinary uncommitted part of its reservation,
    /// which is what [`Self::release`] and a whole-slot decommit expect
    /// to find.
    fn withdraw(&self, _virt: VirtRange) -> Result<(), AddressSpaceError> {
        Err(AddressSpaceError::SubstitutionUnsupported)
    }

    /// Look up the current state of `addr`. Lock-free.
    fn translate(&self, addr: VirtAddr) -> Translation;

    /// Turn `virt` into a demand-commit region.
    ///
    /// The range is recorded as committed with `flags` and every
    /// intermediate page-table level it spans is built, but no leaf
    /// entry is written: every page of it still faults, and
    /// [`Self::translate`] answers [`Translation::Reserved`] for it
    /// until [`Self::commit_demand_page`] maps one.
    ///
    /// This is the locked half of a demand-commit region and does
    /// everything that needs the lock: the region's bookkeeping and the
    /// page-table levels above the leaf, which are what a fault-time
    /// commit must find already there. Building a level from fault
    /// context would take this address space's own lock, and a fault
    /// arrives inside whatever the interrupted code was doing —
    /// including a path already holding it — so it is done here instead,
    /// once, on the ordinary path.
    ///
    /// A backend that cannot separate the levels from the leaves reports
    /// [`AddressSpaceError::DemandCommitUnsupported`]; there is no
    /// weaker version of the guarantee to fall back to, because a
    /// consumer that asked for it cannot take the fault any other way.
    fn prepare_demand_commit(
        &self,
        _virt: VirtRange,
        _flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        Err(AddressSpaceError::DemandCommitUnsupported)
    }

    /// Map one page inside a prepared demand-commit region, from fault
    /// context, without taking this address space's lock.
    ///
    /// `frame` is one page of memory in the kernel's own view of
    /// physical memory — exactly what this address space's frame source
    /// hands out and takes back — and the caller gives up ownership of
    /// it: [`Self::end_demand_commit`] returns it to that source with
    /// every other page of the region.
    ///
    /// The page goes from unmapped to mapped, so no processor can hold a
    /// translation for it and the local invalidate this does is the
    /// whole of the TLB work; there is no shootdown and nothing to wait
    /// for. `addr` must lie inside a range [`Self::prepare_demand_commit`]
    /// prepared, or the call reports
    /// [`AddressSpaceError::NotDemandCommit`] rather than building the
    /// missing levels.
    ///
    /// Fails with [`AddressSpaceError::Overlap`] when the page is
    /// already mapped, which is the caller's own race and not a case to
    /// paper over: the frame it handed in is still the caller's to
    /// return.
    fn commit_demand_page(
        &self,
        _addr: VirtAddr,
        _frame: NonNull<u8>,
        _flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        Err(AddressSpaceError::DemandCommitUnsupported)
    }

    /// Undo [`Self::prepare_demand_commit`] for `virt`.
    ///
    /// `mapped` is the part of `virt` a demand commit may have mapped a
    /// page in. Outside it the caller knows nothing ever faulted, and
    /// the backend does not walk there: a consumer that tracks how far
    /// its region was touched hands that in, and one that does not hands
    /// in `virt` itself. Inside it, every page a demand commit mapped is
    /// unmapped and its frame returned; a page nothing ever faulted on
    /// is skipped rather than reported, because a partly committed
    /// region is the normal state of one — that is the whole point of
    /// it. The shootdown is the one [`Self::decommit`] does, for the
    /// same reason: a frame is not reusable while another processor can
    /// still translate to it.
    ///
    /// A `mapped` that reaches outside `virt` is reported as
    /// [`AddressSpaceError::NotDemandCommit`].
    fn end_demand_commit(
        &self,
        _virt: VirtRange,
        _mapped: VirtRange,
    ) -> Result<(), AddressSpaceError> {
        Err(AddressSpaceError::DemandCommitUnsupported)
    }

    /// Relocate the physical backing of an already-committed range
    /// without changing its virtual base address.
    ///
    /// A complete bare-metal implementation must:
    ///
    /// 1. Walk the page table and snapshot the current PTE flags
    ///    plus physical frame for every committed page in `virt`.
    /// 2. Allocate a fresh contiguous physical run from the
    ///    backend's PMM (not the kernel global allocator — those
    ///    frames are unconstrained by the user-pool free list and
    ///    may not even be reachable through the HHDM the backend
    ///    expects). The required primitive is a per-platform
    ///    `PhysFrameAllocator::allocate(node, count, zero_first_use=false)`
    ///    that returns a contiguous `PhysFrameRange`.
    /// 3. Copy bytes through the kernel data view of both the source
    ///    and destination frames (HHDM on x86/aarch64,
    ///    identity-map on riscv).
    /// 4. Atomically swap each PTE's PPN field, preserving the
    ///    flags captured in step 1.
    /// 5. Issue a TLB shootdown for every covered virtual page on
    ///    every processor that may have run in this AS — the SMP-
    ///    correctness requirement in AGENTS §3.4. AArch64 broadcast
    ///    `tlbi vaale1is` already fans out via the inner-shareable
    ///    domain; x86 needs an IPI shootdown protocol on top of the
    ///    wake-IPI infrastructure that landed in `e1fad4d`; riscv
    ///    needs `remote_sfence_vma` SBI calls.
    /// 6. Return the old `PhysFrameRange` to the PMM.
    /// 7. Roll back partial work on failure: every successfully
    ///    relocated page in this call must be reverted (rare
    ///    error path, but `OutOfFrames` mid-range is recoverable).
    ///
    /// The default impl reports unsupported. Backends opt in only
    /// after the listed prerequisites are met, surfacing unsupported
    /// honestly rather than shipping a half-correct version that
    /// races TLBs or hands an upper layer a frame the page-fault
    /// handler does not own.
    fn relocate(&self, _virt: VirtRange) -> Result<(), AddressSpaceError> {
        Err(AddressSpaceError::InvalidFlags)
    }

    /// Detach a batch of committed pages so their frames can be swapped out.
    ///
    /// Each `(addr, token)` in `requests` has its leaf entry replaced by a
    /// not-present entry carrying `token`, then the local TLB is invalidated
    /// and every other processor that has run in this space acknowledges one
    /// shootdown per contiguous run of actually-detached pages (§3.5). Each
    /// detached page's frame remains allocated and is returned inside a
    /// [`DetachedPage`] so the caller can read its bytes directly after the
    /// shootdown and either free the frame ([`Self::free_detached_page`]) or
    /// remap that exact frame back without allocating
    /// ([`Self::put_back_page`]).
    ///
    /// Reading after the shootdown is what makes every copy complete: a store
    /// from a processor that was still running in the space has landed in the
    /// frame before the copy or faulted on the not-present entry, and cannot
    /// land in a frame that has already been read.
    ///
    /// One outcome is pushed onto `out` for each entry in `requests`, in
    /// order. A page that cannot be detached leaves its bookkeeping and leaf
    /// untouched, records its error in `out`, and does not stop the rest of
    /// the batch; shootdown runs cover only the pages that were actually
    /// detached.
    fn detach_pages(
        &self,
        requests: &[(VirtAddr, SwapToken)],
        out: &mut Vec<Result<DetachedPage, AddressSpaceError>>,
    ) {
        out.extend(
            requests
                .iter()
                .map(|_| Err(AddressSpaceError::SwapUnsupported)),
        );
    }

    /// Put a detached page back by remapping its still-allocated frame,
    /// allocating nothing and issuing no remote shootdown.
    ///
    /// The flags come from the address space's current record of the page
    /// (reflecting any `protect` that ran while the page was detached). On
    /// `Ok(())`, the address space owns the frame again. On `Err`, the caller
    /// still owns the [`DetachedPage`] inside [`PutBackError`].
    fn put_back_page(&self, page: DetachedPage) -> Result<(), PutBackError> {
        Err(PutBackError {
            page,
            error: AddressSpaceError::SwapUnsupported,
        })
    }

    /// Return a detached page's frame to this address space's own pool once
    /// the caller has finished reading its bytes.
    fn free_detached_page(&self, _page: DetachedPage) {}

    /// Put a swapped-out page back at `addr`, but only while its entry
    /// still carries `expected`.
    ///
    /// A fresh frame is taken from this address space's pool and `fill`
    /// writes the page's bytes into it, one whole frame as `&mut [u8]`
    /// for the duration of the call: the address space never hands a raw
    /// frame out. `fill` must write every byte, runs before the address
    /// space takes its own lock (so the lock covers bookkeeping and the
    /// leaf write only) and cannot fail: whatever it copies or decodes
    /// from is valid by the time this is called.
    ///
    /// The lock is then taken and the entry checked against `expected`.
    /// A page with no swap entry returns [`AddressSpaceError::NotSwapped`],
    /// and one whose entry carries another token returns
    /// [`AddressSpaceError::SwapTokenChanged`]: the caller read its token
    /// before the page was reinstated and swapped out again under another,
    /// and the bytes it holds are not this page's. Either way the entry is
    /// untouched and the frame goes back to the pool.
    ///
    /// Otherwise the page is mapped with the flags it had when it left,
    /// read from the address space's own record so a caller never has to
    /// remember them. It becomes readable at `addr` already complete: no
    /// processor can observe a half-restored page, which matters because
    /// the faulting processor is not the only one that may touch it.
    /// [`AddressSpaceError::OutOfFrames`] is returned, with the entry
    /// untouched, when the pool has no frame.
    fn swap_in_page<Fill>(
        &self,
        _addr: VirtAddr,
        _expected: SwapToken,
        _fill: Fill,
    ) -> Result<(), AddressSpaceError>
    where
        Fill: FnOnce(&mut [u8]),
    {
        Err(AddressSpaceError::SwapUnsupported)
    }

    /// The swap token the entry at `addr` carries, or `None` when the
    /// page is not swapped out.
    ///
    /// Lock-free, because the page-fault path calls it from trap
    /// context where taking the address space's lock would deadlock
    /// against whichever processor is mutating the page table.
    fn swapped_token(&self, _addr: VirtAddr) -> Option<SwapToken> {
        None
    }

    /// Visit every committed page this address space holds for `owner`,
    /// reporting how recently the hardware saw it and clearing the
    /// access flag so the next scan measures a fresh interval.
    ///
    /// `visit` returns `false` to stop the scan early, which is how a
    /// swap-out pass keeps its batch bounded. The return value is the
    /// number of pages visited.
    ///
    /// `owner` is an opaque tag the kernel attached when the page was
    /// committed; this layer never interprets it.
    fn scan_committed_pages<Visit>(&self, _owner: u64, _visit: Visit) -> usize
    where
        Visit: FnMut(VirtAddr, PageFlags, PageAge) -> bool,
    {
        0
    }

    /// Bytes of this address space's own pool it holds for `owner` right
    /// now. A swapped-out page holds none, and neither does a page whose
    /// leaf shows memory that is not the pool's.
    ///
    /// `owner` is the opaque tag the kernel attached at commit; this
    /// layer never interprets it. Every backend answers, because the
    /// kernel ranks and accounts what a kill returns by it, and a
    /// backend that answered nothing would make every instance look
    /// free to kill.
    fn owned_resident_bytes(&self, owner: u64) -> u64;

    /// [`Self::owned_resident_bytes`] for every owner at once, in one
    /// pass under whatever lock the backend holds its records in.
    ///
    /// `visit` receives `(owner, bytes)` parts: an owner may be visited
    /// more than once, and the sum of its parts is what
    /// [`Self::owned_resident_bytes`] answers for it at the moment of
    /// the pass. The untagged owner the kernel attaches to its own
    /// mappings is not visited. `visit` runs with the backend's lock
    /// held, so it must not call back into this address space.
    fn visit_owned_resident_bytes<Visit>(&self, visit: Visit)
    where
        Visit: FnMut(u64, u64);

    /// Take the swap tokens this address space dropped on its own.
    ///
    /// `release`, `decommit` and a `commit` that lands on top of a
    /// swapped page all discard entries whose backing store is still
    /// held by a [`SwapBackend`]. Those tokens are queued here rather
    /// than released inline, because the address space runs under a
    /// spinlock and releasing is asynchronous. The kernel drains the
    /// queue from a task and hands each token to the backend.
    ///
    /// Returns the number of tokens visited.
    fn drain_orphaned_swap_tokens<Visit>(&self, _visit: Visit) -> usize
    where
        Visit: FnMut(SwapToken),
    {
        0
    }

    /// Allocates an immutable, reference-counted frame image initialised with
    /// `data`. `data.len()` must be a non-zero multiple of `PhysFrame::SIZE`.
    fn create_cow_image(&self, _data: &[u8]) -> Result<CowImageId, AddressSpaceError> {
        Err(AddressSpaceError::CowUnsupported)
    }

    /// Drops the caller's handle to `image`.
    ///
    /// Existing copy-on-write mappings created from `image` stay valid until
    /// they are unmapped or broken by writes; the image's frames return to the
    /// address space's pool once both the handle and the last mapping are gone.
    fn release_cow_image(&self, _image: CowImageId) -> Result<(), AddressSpaceError> {
        Err(AddressSpaceError::CowUnsupported)
    }

    /// Maps `image` privately copy-on-write at `virt` with logical permissions
    /// `flags`.
    ///
    /// `virt` must lie inside an existing reservation, have the exact byte
    /// length of `image`, and not overlap a substituted region. Any existing
    /// anonymous or copy-on-write mapping in `virt` is replaced atomically with
    /// respect to the reservation lock, with a full TLB shootdown before any
    /// displaced frames return to the pool. Hardware leaf entries are installed
    /// read-only even when `flags` includes [`PageFlags::WRITE`]; the first
    /// store to a page triggers [`Self::resolve_cow_fault`].
    fn map_cow_image(
        &self,
        _virt: VirtRange,
        _image: CowImageId,
        _flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        Err(AddressSpaceError::CowUnsupported)
    }

    /// Resolves a write fault at `addr` when `addr` lies in a writable
    /// copy-on-write mapping.
    ///
    /// Returns `Ok(true)` once `addr`'s page is backed by a private writable
    /// frame (including when another processor already resolved the same page),
    /// `Ok(false)` when `addr` is not a writable copy-on-write page, and
    /// `Err(AddressSpaceError::OutOfFrames)` when the private copy frame could
    /// not be allocated.
    fn resolve_cow_fault(&self, _addr: VirtAddr) -> Result<bool, AddressSpaceError> {
        Err(AddressSpaceError::CowUnsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::{VirtAddr, VirtRange};

    const SPAN: usize = 2 * 1024 * 1024;

    fn starts(start: usize, byte_len: usize) -> alloc::vec::Vec<usize> {
        VirtRange::new(VirtAddr::new(start), byte_len)
            .block_starts(SPAN)
            .map(VirtAddr::raw)
            .collect()
    }

    #[test]
    fn a_range_yields_its_start_then_every_block_boundary_below_its_end() {
        let start = SPAN + 4096;
        assert_eq!(
            starts(start, 2 * SPAN),
            alloc::vec![start, 2 * SPAN, 3 * SPAN],
            "a range straddling three blocks visits each once"
        );
    }

    #[test]
    fn an_aligned_range_of_one_block_yields_its_start_alone() {
        assert_eq!(starts(4 * SPAN, SPAN), alloc::vec![4 * SPAN]);
    }

    #[test]
    fn a_range_shorter_than_a_block_yields_its_start_alone() {
        assert_eq!(starts(4 * SPAN + 8192, 4096), alloc::vec![4 * SPAN + 8192]);
    }

    #[test]
    fn an_empty_range_yields_nothing() {
        assert!(starts(SPAN, 0).is_empty());
    }

    #[test]
    fn encloses_is_inclusive_of_the_edges_and_nothing_past_them() {
        let outer = VirtRange::new(VirtAddr::new(SPAN), SPAN);
        assert!(outer.encloses(outer));
        assert!(outer.encloses(VirtRange::new(VirtAddr::new(SPAN + 4096), 4096)));
        assert!(!outer.encloses(VirtRange::new(VirtAddr::new(SPAN - 4096), 8192)));
        assert!(!outer.encloses(VirtRange::new(VirtAddr::new(2 * SPAN - 4096), 8192)));
    }
}
