//! Native user execution: code compiled for the processor's own instruction
//! set, run at its lowest privilege level in an address space of its own.
//!
//! The contract names hardware properties only: isolated user address
//! spaces, a user register context that runs until the processor leaves
//! user mode, and the reason it left. Which userspace ABI the code speaks
//! (Linux's syscall numbers, its errno values, its signal frames) is the
//! consumer's business, decoded from the architectural registers this
//! contract exposes.
//!
//! # Consumers
//!
//! The kernel's Linux process host is the first: it maps an ELF image,
//! builds the initial stack, resumes a context until it stops, and answers
//! each system call, `brk`, `munmap`, `mprotect`, `mremap` and `madvise`
//! among them through the space's removal, protection, move and discard
//! operations. The shape also carries what comes next on the same surface:
//! several threads of one process running on several processors in one
//! space, whose concurrent removals the slice count and shootdown below
//! already cover; signal delivery that saves and restores the complete
//! register and extended state; and copy-on-write duplication of a space,
//! which narrows every page with [`UserSpace::protect`]'s shootdown and
//! answers the write faults that follow through
//! [`UserSpace::resolve_fault`].
//!
//! # Concurrency contract
//!
//! - A [`UserSpace`] is shared: every thread of a process resumes its own
//!   context against the same space, on any processor, at the same time.
//!   Every operation takes `&self`. Operations that change the page tables
//!   serialise on a per-space spin lock held for the walk alone, never
//!   across an `.await` and never reached from interrupt context.
//! - Mapping only makes not-present pages present, which no processor can
//!   have cached, so it needs no shootdown and is visible to every slice
//!   that starts after it returns. An operation that removes a translation
//!   or narrows its permissions must invalidate it on every processor that
//!   has run a slice of the space since the translation was installed, and
//!   free nothing it removed until each of them has acknowledged.
//! - Every backend's slice exit leaves no translation of the space usable
//!   on its processor, so the processors that can hold one are exactly
//!   those running a slice of the space at that moment. A space tracks its
//!   running slices per processor: a slice is recorded on its processor
//!   before it loads the space's root and cleared after its exit has dropped
//!   the translations, and a removal or cross-processor serializing barrier
//!   reads those per-processor slots after its prior stores are visible. A
//!   removal that finds no slice running needs no remote invalidation; one
//!   that finds any runs the backend's own shootdown (an IPI broadcast and
//!   its acknowledgements, or a broadcast TLB maintenance instruction and
//!   the barrier that completes it) before it returns.
//! - [`UserSpace::serialize_active_slices`] and
//!   [`UserSpace::serialize_processors`] issue a synchronous cross-processor
//!   memory and instruction-stream serializing barrier to every targeted
//!   online processor (excluding the calling processor) and return only once
//!   every targeted processor has completed it. Processors not in the target
//!   set — including parked idle processors and processors running unrelated
//!   address spaces — are never interrupted.
//! - [`UserSpace::unmap`], [`UserSpace::discard`], a narrowing
//!   [`UserSpace::protect`] and [`UserSpace::remap`] remove or narrow
//!   translations. Each holds the space's lock from its first table write
//!   through the shootdown, then frees the frames it removed; the lock is
//!   never taken with interrupts masked, so a processor spinning on it
//!   still acknowledges the shootdown. When one returns, no processor can
//!   reach a removed frame or use a removed access through a stale
//!   translation, and a moved page is reachable only at its new address.
//! - A widening [`UserSpace::protect`] and [`UserSpace::resolve_fault`]
//!   only add access, so they send no shootdown. A slice elsewhere that
//!   still holds the narrower translation faults on it; the fault is
//!   spurious, and [`UserSpace::resolve_fault`] answers it as resolved, so
//!   the owner resumes the context and the processor walks the tables
//!   again.
//! - Each operation is atomic with respect to every other operation and
//!   to every slice. A caller that composes several (a query, then a
//!   mapping it decided on) serialises its own compositions; the contract
//!   orders nothing across calls.
//! - [`UserSpace::read`] and [`UserSpace::write`] copy through the kernel's
//!   own mapping of the backing frames, never through a user address. They
//!   may run while slices of the same space run elsewhere; user code sees
//!   the bytes as it would another thread's stores.
//! - A [`UserContext`] is single-owner: `Send`, never `Sync`, one slice at a
//!   time. [`UserContext::resume`] runs on the calling processor and returns
//!   with no processor-local state of the context left installed (address
//!   space root, thread pointer, system-call entry, extended state), so the
//!   owner may move the context to another processor between slices.
//! - A slice is bounded. It ends at the first interrupt the processor
//!   takes, its timer included, and a backend publishes this capability only
//!   when its timer interrupts every processor at a bounded period whatever
//!   user code does. A program that never traps therefore cannot hold a
//!   processor, and the context's owner observes every pending event within
//!   one timer period. An interrupt class the kernel itself keeps masked
//!   stays masked in user mode, so a slice never ends on an interrupt no
//!   handler will take.
//! - An asynchronous error the processor reports while user code runs (an
//!   AArch64 SError) ends the slice as a [`FaultKind::Bus`] fault of the
//!   program: the slice it interrupted is the one it is attributed to.
//! - `resume` is called from task context with interrupts enabled. It
//!   occupies its processor for at most one slice and does not suspend.
//! - A page may be mapped writable and executable at once, and user code
//!   makes its own stores visible to its instruction fetches by the means
//!   its ISA gives user mode: x86 keeps the two coherent, and an AArch64
//!   backend lets EL0 read `CTR_EL0` and run the `DC`/`IC` maintenance
//!   instructions on every processor before any slice runs there.
//! - Every register a slice can change, general, flags, vector and every
//!   extended-state component the processor enables for user mode, is saved
//!   when the slice ends and restored when the next one starts; the kernel's
//!   own state is saved and restored around the slice the same way.
//!
//! # Isolation contract
//!
//! A space keeps the kernel's half mapped while user code runs, so the
//! processor's privilege checks are all that separate the two, in both
//! directions. A backend publishes the capability only when every one of
//! its processors provides each of these, and otherwise refuses it with
//! [`NativeUnavailable::MissingProtection`] naming the first one missing:
//!
//! - Kernel mode cannot fetch an instruction from a page user mode can
//!   reach: x86 `CR4.SMEP` on every processor, AArch64 `PXN` on every
//!   EL0 mapping and on every table above one.
//! - Kernel mode cannot load from or store to such a page: x86 `CR4.SMAP`
//!   and AArch64 `PSTATE.PAN` (set on every exception entry by a clear
//!   `SCTLR_EL1.SPAN`) on every processor. The kernel never needs to lift
//!   either, because [`UserSpace::read`] and [`UserSpace::write`] reach
//!   user memory through the kernel's own mapping of its frames.
//! - User mode cannot read kernel memory through a speculative load the
//!   privilege check refuses only at retirement: the processor declares
//!   itself unaffected by rogue data cache load, x86
//!   `IA32_ARCH_CAPABILITIES.RDCL_NO` (or AMD's `AuthenticAMD` architectural
//!   immunity) and AArch64 `ID_AA64PFR0_EL1.CSV3`.
//!   No processor that lacks it runs user code, because the kernel's half
//!   stays mapped and no page-table isolation separates it.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::convert::Infallible;
use core::ptr::NonNull;

use thiserror::Error;

use crate::device::DeviceRegion;
use crate::hv::RegisterId;
use crate::vmm::{PageFlags, SwapToken, VirtAddr, VirtRange};

/// The instruction set a native program is compiled for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstructionSet {
    X86_64,
    Aarch64,
    Riscv64,
}

/// A hardware protection the isolation contract requires, by its
/// architectural name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum Protection {
    /// x86 supervisor-mode execution prevention,
    /// `CPUID.(EAX=07H,ECX=0):EBX[7]`.
    #[error("SMEP (supervisor-mode execution prevention)")]
    Smep,
    /// x86 supervisor-mode access prevention,
    /// `CPUID.(EAX=07H,ECX=0):EBX[20]`.
    #[error("SMAP (supervisor-mode access prevention)")]
    Smap,
    /// x86 `IA32_ARCH_CAPABILITIES.RDCL_NO`, bit 0 of an MSR that
    /// `CPUID.(EAX=07H,ECX=0):EDX[29]` declares.
    #[error("RDCL_NO (not affected by rogue data cache load)")]
    RdclNo,
    /// AArch64 FEAT_PAN, `ID_AA64MMFR1_EL1.PAN` nonzero.
    #[error("FEAT_PAN (privileged access never)")]
    Pan,
    /// AArch64 FEAT_CSV3, `ID_AA64PFR0_EL1.CSV3` nonzero.
    #[error("FEAT_CSV3 (not affected by rogue data cache load)")]
    Csv3,
}

/// Why a platform offers no native user execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum NativeUnavailable {
    #[error("this platform has no native user execution")]
    Unsupported,
    #[error("native user execution requires {0}, which this processor lacks")]
    MissingProtection(Protection),
}

/// Why a native operation was refused. Every refusal leaves the space or
/// context it was asked of unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum NativeError {
    #[error("address range is empty, wraps, or lies outside the user range")]
    Address,
    #[error("range overlaps an existing user mapping")]
    Overlap,
    #[error("user memory is exhausted")]
    OutOfMemory,
    #[error("an address in the range is not mapped with the required access")]
    NotMapped,
    #[error("the mapped page has no resident frame and requires backing resolution")]
    BackingFault,
    #[error("the mapped page is swapped out and must be faulted back in")]
    Swapped,
    #[error("the register does not exist on this instruction set")]
    Register,
}

/// Backing semantics of a mapped user region inside a [`UserSpace`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegionKind {
    /// Private anonymous mapping: uncommitted pages zero-fill on fault and
    /// copy-on-write on [`UserSpace::clone_cow`].
    PrivateAnonymous,
    /// Private file-backed mapping: uncommitted pages return
    /// [`NativeError::BackingFault`] from [`UserSpace::resolve_fault`] so the
    /// caller can check file EOF (`SIGBUS`) or load file contents; committed
    /// frames copy-on-write on [`UserSpace::clone_cow`].
    PrivateFile,
    /// Shared mapping (`MAP_SHARED`, anonymous or file-backed): attached
    /// [`SharedFrame`]s stay writable in hardware across
    /// [`UserSpace::clone_cow`], `protect`, and `remap`; uncommitted pages
    /// return [`NativeError::BackingFault`] from [`UserSpace::resolve_fault`]
    /// so the caller attaches the shared object's frame (or raises `SIGBUS`
    /// past EOF).
    Shared,
    /// Shared device-memory mapping (e.g. a host-visible GPU aperture or
    /// pinned DMA buffer): hardware PTEs carry the region's memory kind,
    /// stay shared across [`UserSpace::clone_cow`], are never swapped out or
    /// zero-discarded, and release their [`SharedDeviceMapping`] lease only
    /// after unmapping and completing any TLB shootdown.
    Device,
}

/// A reference-counted device-memory mapping backed by a static destructor.
///
/// Dropping the last [`Arc<SharedDeviceMapping>`] releases the underlying
/// aperture placement or pinned DMA buffer after every user translation and
/// TLB entry referencing it has been removed.
#[derive(Debug)]
pub struct SharedDeviceMapping {
    region: DeviceRegion,
    kernel_alias: Option<NonNull<u8>>,
    context: NonNull<()>,
    drop_fn: fn(NonNull<()>),
}

// SAFETY: `SharedDeviceMapping` owns an immutable device physical region and a
// static destructor invoked once its last `Arc` drops after every user
// translation has been invalidated.
unsafe impl Send for SharedDeviceMapping {}
// SAFETY: `SharedDeviceMapping` exposes only immutable region metadata and
// synchronises teardown through `Arc` refcounting.
unsafe impl Sync for SharedDeviceMapping {}

impl SharedDeviceMapping {
    /// Wraps a device physical region released by `drop_fn(context)` on drop.
    ///
    /// # Safety
    ///
    /// `region` must be frame-aligned and remain valid until `drop_fn(context)`
    /// runs on drop. When `kernel_alias` is `Some(ptr)`, `[ptr, ptr +
    /// region.physical.bytes)` must remain valid for direct kernel memory reads
    /// and writes until `drop_fn(context)` runs.
    pub const unsafe fn new(
        region: DeviceRegion,
        kernel_alias: Option<NonNull<u8>>,
        context: NonNull<()>,
        drop_fn: fn(NonNull<()>),
    ) -> Self {
        Self {
            region,
            kernel_alias,
            context,
            drop_fn,
        }
    }

    pub const fn region(&self) -> DeviceRegion {
        self.region
    }

    pub const fn kernel_alias(&self) -> Option<NonNull<u8>> {
        self.kernel_alias
    }
}

impl Drop for SharedDeviceMapping {
    fn drop(&mut self) {
        (self.drop_fn)(self.context);
    }
}

/// A reference-counted 4 KiB user frame backed by a static deallocator.
/// Dropping the last [`Arc<SharedFrame>`] returns the frame to its pool.
#[derive(Debug)]
pub struct SharedFrame {
    ptr: NonNull<u8>,
    dealloc: fn(NonNull<u8>),
}

// SAFETY: `SharedFrame` owns a 4 KiB direct-mapped user frame freed once its
// last owner drops; concurrent accesses follow the memory model of the spaces
// mapping it.
unsafe impl Send for SharedFrame {}
// SAFETY: `SharedFrame` exposes only its immutable base pointer and static
// deallocator.
unsafe impl Sync for SharedFrame {}

impl SharedFrame {
    /// Wraps a 4 KiB user frame released by `dealloc` on drop.
    ///
    /// # Safety
    ///
    /// `ptr` must point to a valid, page-aligned 4 KiB direct-mapped user
    /// frame that remains live until `dealloc(ptr)` is called on drop.
    pub const unsafe fn new(ptr: NonNull<u8>, dealloc: fn(NonNull<u8>)) -> Self {
        Self { ptr, dealloc }
    }

    pub const fn as_ptr(&self) -> NonNull<u8> {
        self.ptr
    }

    /// Consumes this handle without running its deallocator, returning the raw
    /// direct-map pointer to the caller.
    pub fn into_raw(self) -> NonNull<u8> {
        let ptr = self.ptr;
        core::mem::forget(self);
        ptr
    }
}

impl Drop for SharedFrame {
    fn drop(&mut self) {
        (self.dealloc)(self.ptr);
    }
}

/// What a user slice ran into when it ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// The program executed the system-call instruction. Its arguments are
    /// in the context's registers, and the context resumes after it.
    SystemCall,
    /// The processor's timer interrupt ended the slice.
    Preempted,
    /// Any other interrupt ended the slice. The program did nothing.
    Interrupted,
    /// The program faulted. The context resumes at the faulting
    /// instruction, which faults again unless its cause was removed.
    Fault(UserFault),
}

/// An exception user code raised: synchronous, or the asynchronous error
/// of [`FaultKind::Bus`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserFault {
    pub kind: FaultKind,
    /// The faulting instruction.
    pub instruction: VirtAddr,
}

/// The class of a user fault, in the terms userspace ABIs deliver them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultKind {
    /// An access the address space refused.
    Page {
        address: VirtAddr,
        /// The access attempted: exactly one of read, write or execute.
        access: PageFlags,
        /// Whether a translation existed and refused the access, rather
        /// than no translation existing at all.
        present: bool,
    },
    /// An undefined or unavailable instruction.
    InvalidInstruction,
    /// An integer division fault or an unmasked floating-point exception.
    Arithmetic,
    /// A breakpoint instruction or a debug trap.
    Breakpoint,
    /// A privileged or protection-violating instruction, a non-canonical
    /// address, or a control-flow-protection violation.
    Protection,
    /// A misaligned access the processor refused.
    Alignment,
    /// An external abort: the memory system reported an error for an access
    /// of the program, synchronously or as an asynchronous error taken while
    /// it ran. `instruction` is where the program resumes, not necessarily
    /// the access that caused the error.
    Bus,
}

/// The platform's native execution capability. [`crate::cpu::Cpu::native`]
/// exposes it only when every property the module docs state holds;
/// platforms without it use the uninhabited `Infallible` implementation.
pub trait NativeExecution: Send + Sync + 'static {
    type Space: UserSpace;
    type Context: UserContext<Space = Self::Space>;

    fn instruction_set(&self) -> InstructionSet;

    /// The addresses user code can map: the lowest page above the null
    /// guard up to the end of the user half.
    fn user_range(&self) -> VirtRange;

    /// An empty space: the kernel's half is present and inaccessible to
    /// user code, the user half has no mapping.
    fn create_space(&self) -> Result<Self::Space, NativeError>;

    /// A context whose first slice starts at `entry` with `stack` as its
    /// stack pointer, every other register in its architectural initial
    /// state.
    fn create_context(
        &self,
        entry: VirtAddr,
        stack: VirtAddr,
    ) -> Result<Self::Context, NativeError>;
}

/// A user address space. See the module docs for its concurrency contract.
///
/// # Safety
///
/// No user mapping aliases kernel memory or a frame another space owns, and
/// a page is reachable from user mode only with the flags it was mapped
/// with. Dropping a space releases its frames; the caller's borrow during
/// [`UserContext::resume`] guarantees no slice of it is running then.
pub unsafe trait UserSpace: Send + Sync + 'static {
    /// Reserves private zero-fill-on-demand pages covering `range` with `flags`
    /// and copies `contents` to `range.start`, committing frames for the
    /// pages `contents` touches and leaving any remaining pages uncommitted
    /// until their first touch. `range` need not be page aligned; every page
    /// it touches is mapped. Fails, mapping nothing, when `contents` is
    /// longer than the range or any covered page is already mapped. Any
    /// combination of read, write and execute is a valid `flags`, write and
    /// execute together included.
    fn map(&self, range: VirtRange, contents: &[u8], flags: PageFlags) -> Result<(), NativeError>;

    /// Reserves `byte_len` bytes (a page multiple) of private
    /// zero-fill-on-demand pages at the first free range at or above `hint`,
    /// else at the first free range of the user range, and returns where.
    /// Pages take no backing frame until first touched.
    fn map_anywhere(
        &self,
        hint: VirtAddr,
        byte_len: usize,
        flags: PageFlags,
    ) -> Result<VirtRange, NativeError>;

    /// Copies `output.len()` bytes mapped readable starting at `address`.
    fn read(&self, address: VirtAddr, output: &mut [u8]) -> Result<(), NativeError>;

    /// Whether `byte_len` bytes from `address` are mapped writable.
    fn check_writable(&self, address: VirtAddr, byte_len: usize) -> Result<(), NativeError>;

    /// Copies `bytes` to `address`, which must be mapped writable over the
    /// whole length; nothing is written otherwise.
    fn write(&self, address: VirtAddr, bytes: &[u8]) -> Result<(), NativeError>;

    /// Copies `bytes` into already-mapped pages starting at `address`
    /// regardless of their user write permission, committing uncommitted
    /// frames from the user memory pool and breaking copy-on-write sharing as
    /// needed. Fails with [`NativeError::OutOfMemory`] if user memory is
    /// exhausted, or [`NativeError::NotMapped`] / [`NativeError::Address`] if
    /// any byte falls outside a mapped user page.
    fn populate(&self, address: VirtAddr, bytes: &[u8]) -> Result<(), NativeError>;

    /// Atomically loads the 32-bit little-endian word at the 4-byte-aligned
    /// `address`, coherent with user-mode atomic operations on every
    /// processor. Fails with [`NativeError::Address`] when `address` is
    /// misaligned or outside the user range, and [`NativeError::NotMapped`]
    /// when the page is not mapped readable.
    fn atomic_load_u32(&self, address: VirtAddr) -> Result<u32, NativeError>;

    /// Atomically stores `value` at the 4-byte-aligned `address`, committing a
    /// discarded writable page first and coherent with user-mode atomic
    /// operations on every processor.
    fn atomic_store_u32(&self, address: VirtAddr, value: u32) -> Result<(), NativeError>;

    /// Atomically compares the 32-bit word at the 4-byte-aligned `address`
    /// with `expected` and, if equal, replaces it with `desired`, coherent
    /// with user-mode atomic operations on every processor. Requires both
    /// read and write access on the page.
    fn atomic_compare_exchange_u32(
        &self,
        address: VirtAddr,
        expected: u32,
        desired: u32,
    ) -> Result<Result<u32, u32>, NativeError>;

    /// Removes every mapped page of `range`, a page-aligned range inside
    /// the user range, and frees its frame once the shootdown completes.
    /// Pages of the range that are not mapped are skipped.
    fn unmap(&self, range: VirtRange) -> Result<(), NativeError>;

    /// Replaces the access of every page of the page-aligned `range` with
    /// `flags`, any combination of read, write and execute. Fails, changing
    /// nothing, when a page of the range is not mapped. Pages that lose an
    /// access are shot down before it returns.
    fn protect(&self, range: VirtRange, flags: PageFlags) -> Result<(), NativeError>;

    /// Releases the frame behind every mapped page of the page-aligned
    /// `range` once the shootdown completes, keeping the page mapped with
    /// its access: its next access reads zeros, and commits a zero-filled
    /// frame through [`Self::resolve_fault`] or a copy. Pages of the range
    /// that are not mapped are skipped.
    fn discard(&self, range: VirtRange) -> Result<(), NativeError>;

    /// Moves the pages of `from` to the start of `to`, each keeping its
    /// frame (or its uncommitted state) and its access, and reserves
    /// zero-fill-on-demand pages with the same access over the rest of
    /// `to` without committing frames until touched. Both ranges are page
    /// aligned and disjoint, `to` is at least as long as `from` and has no
    /// mapping, and every page of `from` is mapped with one access; anything
    /// else fails with nothing changed. When it returns, `from` has no
    /// mapping and no processor holds a translation of it.
    fn remap(&self, from: VirtRange, to: VirtRange) -> Result<(), NativeError>;

    /// Answers a page fault a slice reported at `address` for `access`
    /// (one of read, write or execute). Succeeds, and the context may
    /// resume, when the page is mapped with that access: an uncommitted
    /// page (newly reserved or discarded) gets its zero-filled frame here,
    /// and a page that already has one faulted on a translation an earlier,
    /// narrower state left on that processor. Fails with
    /// [`NativeError::NotMapped`] when the page is not mapped with
    /// `access`, so the fault is the program's.
    fn resolve_fault(&self, address: VirtAddr, access: PageFlags) -> Result<(), NativeError>;

    /// The first run of the page-aligned `range` mapped contiguously with
    /// one access, clipped to `range`: the lowest mapped page of the range
    /// starts it, and the first unmapped page or change of access ends it.
    /// `None` when no page of the range is mapped.
    fn mapping(&self, range: VirtRange) -> Option<Mapping>;

    /// The first page-aligned free range of `byte_len` bytes, a nonzero
    /// page multiple, at or above `hint`, else in the whole user range:
    /// the placement [`Self::map_anywhere`] chooses. `None` when none is
    /// free.
    fn free_range(&self, hint: VirtAddr, byte_len: usize) -> Option<VirtAddr>;

    /// Duplicates this address space with copy-on-write sharing of every
    /// committed frame (`fork(2)`).
    ///
    /// Both spaces keep identical logical mappings and access flags. Writable
    /// committed pages are narrowed to read-only in hardware and shot down on
    /// any active slice of `self` before returning, so neither space mutates a
    /// shared frame; a subsequent write fault or kernel write copies the page
    /// privately (or upgrades it in place when only one owner remains).
    fn clone_cow(&self) -> Result<Self, NativeError>
    where
        Self: Sized;

    /// Whether the committed page containing `address` is currently shared
    /// copy-on-write with another address space (untouched since `clone_cow`).
    fn is_page_shared(&self, _address: VirtAddr) -> bool {
        false
    }

    /// Installs or clears lightweight guard markers on every page of the
    /// page-aligned `range`. Every page of `range` must be mapped (and not a
    /// device mapping). Installing a guard discards any resident frame,
    /// invalidates translations on active slices, and causes future accesses
    /// and fault resolutions on those pages to fail with
    /// [`NativeError::NotMapped`] while keeping the enclosing region's
    /// permissions intact across [`Self::protect`] and [`Self::clone_cow`].
    fn set_guard(&self, _range: VirtRange, _guarded: bool) -> Result<(), NativeError> {
        Ok(())
    }

    /// Reserves page-aligned `range` with `flags` and backing `kind` without
    /// committing frames.
    fn map_region(
        &self,
        range: VirtRange,
        flags: PageFlags,
        _kind: RegionKind,
    ) -> Result<(), NativeError> {
        self.map(range, &[], flags)
    }

    /// Reserves `byte_len` bytes (a page multiple) with `flags` and backing
    /// `kind` at the first free range at or above `hint`, else anywhere.
    fn map_region_anywhere(
        &self,
        hint: VirtAddr,
        byte_len: usize,
        flags: PageFlags,
        _kind: RegionKind,
    ) -> Result<VirtRange, NativeError> {
        self.map_anywhere(hint, byte_len, flags)
    }

    /// Whether this address space raises [`NativeError::BackingFault`] for
    /// uncommitted [`RegionKind::PrivateFile`] and [`RegionKind::Shared`]
    /// pages, enabling lazy demand-paged backing resolution.
    fn supports_demand_backing(&self) -> bool {
        false
    }

    /// Returns the page-aligned address of the first uncommitted page inside
    /// `range` that belongs to a backing-fault region
    /// ([`RegionKind::PrivateFile`] or [`RegionKind::Shared`]), if any.
    fn first_backing_fault_in(&self, _range: VirtRange) -> Option<VirtAddr> {
        None
    }

    /// Installs `frame` as a shared writable frame at mapped page `base`,
    /// preserving the region's user flags (including `WRITE` when set) and
    /// keeping the frame shared across [`Self::clone_cow`].
    fn attach_shared_frame(
        &self,
        _base: VirtAddr,
        _frame: Arc<SharedFrame>,
    ) -> Result<(), NativeError> {
        Err(NativeError::NotMapped)
    }

    /// Installs `frame` as a read-only copy-on-write frame at mapped
    /// uncommitted page `base`. The hardware translation drops
    /// [`PageFlags::WRITE`] even when the region allows writes, so any write
    /// faults and copies onto a private frame without mutating `frame`, while
    /// clean reads and instruction fetches share `frame` across address spaces.
    fn attach_cow_frame(
        &self,
        _base: VirtAddr,
        _frame: Arc<SharedFrame>,
    ) -> Result<(), NativeError> {
        Err(NativeError::NotMapped)
    }

    /// Installs `frame` as a privately owned frame at mapped uncommitted page
    /// `base` (for staged private file population without extra copies).
    fn install_private_frame(
        &self,
        _base: VirtAddr,
        _frame: SharedFrame,
    ) -> Result<(), NativeError> {
        Err(NativeError::NotMapped)
    }

    /// Maps `range` directly onto `mapping` starting at page-aligned byte
    /// `offset`, using `flags` and the mapping's hardware memory kind.
    fn map_device_at(
        &self,
        _range: VirtRange,
        _flags: PageFlags,
        _mapping: Arc<SharedDeviceMapping>,
        _offset: u64,
    ) -> Result<(), NativeError> {
        Err(NativeError::NotMapped)
    }

    /// Maps `byte_len` bytes of `mapping` starting at page-aligned byte
    /// `offset` at the first free range at or above `hint`, else anywhere.
    fn map_device_anywhere(
        &self,
        _hint: VirtAddr,
        _byte_len: usize,
        _flags: PageFlags,
        _mapping: Arc<SharedDeviceMapping>,
        _offset: u64,
    ) -> Result<VirtRange, NativeError> {
        Err(NativeError::NotMapped)
    }

    /// Copies `output.len()` bytes from mapped pages starting at `address`
    /// through the kernel direct map regardless of user [`PageFlags::READ`]
    /// permission (e.g., after `mprotect(PROT_NONE)`).
    fn read_unrestricted(&self, address: VirtAddr, output: &mut [u8]) -> Result<(), NativeError> {
        self.read(address, output)
    }

    /// Returns the [`SwapToken`] for page `base` if it is currently swapped out.
    fn swapped_token(&self, _base: VirtAddr) -> Option<SwapToken> {
        None
    }

    /// Returns the page-aligned address of the first swapped-out page overlapping
    /// `range`, if any.
    fn first_swapped_in(&self, _range: VirtRange) -> Option<VirtAddr> {
        None
    }

    /// Returns the page-aligned address of the first swapped-out page anywhere in
    /// this address space, if any.
    fn first_swapped_page(&self) -> Option<VirtAddr> {
        None
    }

    /// Total bytes of private pages currently swapped out for this address space.
    fn swapped_bytes(&self) -> u64 {
        0
    }

    /// Total bytes of resident backing frames currently mapped in this address space.
    fn resident_bytes(&self) -> u64 {
        0
    }

    /// Scans private resident pages for swap eviction, clearing hardware accessed
    /// flags when `cold_only` is set, and appends up to `max_pages` candidate page
    /// addresses to `out`. Returns the number of pages visited.
    fn scan_private_pages_for_swap(
        &self,
        _max_visits: usize,
        _cold_only: bool,
        _max_pages: usize,
        _out: &mut Vec<VirtAddr>,
    ) -> usize {
        0
    }

    /// Detaches a private resident page at `base`, unmapping its translation and
    /// completing any TLB shootdown before copying its bytes into `out` and
    /// returning its backing frame to the user memory pool.
    fn swap_out_private_page(
        &self,
        _base: VirtAddr,
        _token: SwapToken,
        _out: &mut [u8],
    ) -> Result<(), NativeError> {
        Err(NativeError::NotMapped)
    }

    /// Reinstates a swapped-out private page at `base` from `bytes`, returning the
    /// [`SwapToken`] the page carried.
    fn swap_in_private_page(
        &self,
        _base: VirtAddr,
        _bytes: &[u8],
    ) -> Result<SwapToken, NativeError> {
        Err(NativeError::NotMapped)
    }

    /// Drains swap tokens orphaned by `unmap`, `discard`, or overwrites into `out`.
    fn drain_orphan_swap_tokens(&self, _out: &mut Vec<SwapToken>) {}

    /// Marks this space as torn down and drains all swap tokens (both previously
    /// orphaned tokens and currently swapped pages) into `out` so the swap service
    /// can release every backend extent.
    fn drain_all_swap_tokens_for_teardown(&self, _out: &mut Vec<SwapToken>) {}

    /// Issues a synchronous cross-processor memory and instruction-stream
    /// serializing barrier to every other processor currently executing a slice
    /// of this address space, returning once each targeted processor has
    /// completed it.
    ///
    /// Processors not executing a slice of this space — including parked idle
    /// processors and processors running unrelated spaces — are not
    /// interrupted. Runs in task context with interrupts enabled.
    fn serialize_active_slices(&self) {}

    /// Issues a synchronous cross-processor memory and instruction-stream
    /// serializing barrier to every online processor whose bit is set in
    /// `processor_mask` (bit `i` corresponds to logical
    /// [`crate::cpu::ProcessorId`] `i`), excluding the calling processor,
    /// returning once each targeted processor has completed it.
    ///
    /// Processors whose bits are clear in `processor_mask` are never
    /// interrupted. Runs in task context with interrupts enabled.
    fn serialize_processors(&self, _processor_mask: u64) {}
}

/// A run of pages mapped with one access, as [`UserSpace::mapping`]
/// reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub range: VirtRange,
    pub flags: PageFlags,
}

/// AArch64 FP/SIMD state: 32 128-bit `Q`/`V` registers plus `FPSR` and `FPCR`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Aarch64FpSimd {
    pub vregs: [u128; 32],
    pub fpsr: u32,
    pub fpcr: u32,
}

/// Architectural floating-point and vector state of a [`UserContext`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExtendedState {
    /// AArch64 NEON/FP state.
    Aarch64FpSimd(Box<Aarch64FpSimd>),
    /// x86-64 XSAVE area in the processor's standard (non-compacted) layout
    /// (Intel SDM vol. 1, §13.4).
    X86Xsave(Vec<u8>),
}

/// One thread of user execution. See the module docs for its concurrency
/// contract.
///
/// # Safety
///
/// `resume` enters user mode only with `space`'s translations and leaves
/// none of the context's processor-local state installed when it returns.
/// No register write lets user code run with more privilege than user mode
/// or with a kernel address as its next instruction or stack.
pub unsafe trait UserContext: Send + 'static {
    type Space: UserSpace;

    /// A register of the detached snapshot.
    fn register(&self, register: RegisterId) -> Result<u64, NativeError>;

    /// Replaces a register of the detached snapshot. Flag bits user mode
    /// cannot hold are cleared when the next slice starts.
    fn set_register(&mut self, register: RegisterId, value: u64) -> Result<(), NativeError>;

    /// The thread pointer user code addresses its thread-local storage by.
    fn thread_pointer(&self) -> VirtAddr;

    /// Replaces the thread pointer; refused outside the user range.
    fn set_thread_pointer(&mut self, address: VirtAddr) -> Result<(), NativeError>;

    /// Reads the thread's hardware floating-point and vector state.
    fn extended_state(&self) -> ExtendedState;

    /// Replaces the thread's hardware floating-point and vector state after
    /// validating every field the hardware checks on restore.
    fn set_extended_state(&mut self, state: &ExtendedState) -> Result<(), NativeError>;

    /// Duplicates the detached architectural snapshot (general, flags, thread
    /// pointer, vector and extended state) into an independent context for a
    /// new thread or child process.
    fn try_clone(&self) -> Result<Self, NativeError>
    where
        Self: Sized;

    /// Runs one slice against `space`.
    fn resume(&mut self, space: &Self::Space) -> Stop;
}

impl NativeExecution for Infallible {
    type Space = Self;
    type Context = Self;
    fn instruction_set(&self) -> InstructionSet {
        match *self {}
    }
    fn user_range(&self) -> VirtRange {
        match *self {}
    }
    fn create_space(&self) -> Result<Self, NativeError> {
        match *self {}
    }
    fn create_context(&self, _: VirtAddr, _: VirtAddr) -> Result<Self, NativeError> {
        match *self {}
    }
}

// SAFETY: no value of this type exists, so none of these methods can run.
unsafe impl UserSpace for Infallible {
    fn map(&self, _: VirtRange, _: &[u8], _: PageFlags) -> Result<(), NativeError> {
        match *self {}
    }
    fn map_anywhere(&self, _: VirtAddr, _: usize, _: PageFlags) -> Result<VirtRange, NativeError> {
        match *self {}
    }
    fn read(&self, _: VirtAddr, _: &mut [u8]) -> Result<(), NativeError> {
        match *self {}
    }
    fn check_writable(&self, _: VirtAddr, _: usize) -> Result<(), NativeError> {
        match *self {}
    }
    fn write(&self, _: VirtAddr, _: &[u8]) -> Result<(), NativeError> {
        match *self {}
    }
    fn populate(&self, _: VirtAddr, _: &[u8]) -> Result<(), NativeError> {
        match *self {}
    }
    fn atomic_load_u32(&self, _: VirtAddr) -> Result<u32, NativeError> {
        match *self {}
    }
    fn atomic_store_u32(&self, _: VirtAddr, _: u32) -> Result<(), NativeError> {
        match *self {}
    }
    fn atomic_compare_exchange_u32(
        &self,
        _: VirtAddr,
        _: u32,
        _: u32,
    ) -> Result<Result<u32, u32>, NativeError> {
        match *self {}
    }
    fn unmap(&self, _: VirtRange) -> Result<(), NativeError> {
        match *self {}
    }
    fn protect(&self, _: VirtRange, _: PageFlags) -> Result<(), NativeError> {
        match *self {}
    }
    fn discard(&self, _: VirtRange) -> Result<(), NativeError> {
        match *self {}
    }
    fn remap(&self, _: VirtRange, _: VirtRange) -> Result<(), NativeError> {
        match *self {}
    }
    fn resolve_fault(&self, _: VirtAddr, access: PageFlags) -> Result<(), NativeError> {
        let _ = access;
        match *self {}
    }
    fn mapping(&self, _: VirtRange) -> Option<Mapping> {
        match *self {}
    }
    fn free_range(&self, _: VirtAddr, _: usize) -> Option<VirtAddr> {
        match *self {}
    }

    fn clone_cow(&self) -> Result<Self, NativeError> {
        match *self {}
    }

    fn map_region(&self, _: VirtRange, _: PageFlags, _: RegionKind) -> Result<(), NativeError> {
        match *self {}
    }

    fn map_region_anywhere(
        &self,
        _: VirtAddr,
        _: usize,
        _: PageFlags,
        _: RegionKind,
    ) -> Result<VirtRange, NativeError> {
        match *self {}
    }

    fn supports_demand_backing(&self) -> bool {
        match *self {}
    }

    fn first_backing_fault_in(&self, _: VirtRange) -> Option<VirtAddr> {
        match *self {}
    }

    fn attach_shared_frame(&self, _: VirtAddr, _: Arc<SharedFrame>) -> Result<(), NativeError> {
        match *self {}
    }

    fn attach_cow_frame(&self, _: VirtAddr, _: Arc<SharedFrame>) -> Result<(), NativeError> {
        match *self {}
    }

    fn install_private_frame(&self, _: VirtAddr, _: SharedFrame) -> Result<(), NativeError> {
        match *self {}
    }

    fn map_device_at(
        &self,
        _: VirtRange,
        _: PageFlags,
        _: Arc<SharedDeviceMapping>,
        _: u64,
    ) -> Result<(), NativeError> {
        match *self {}
    }

    fn map_device_anywhere(
        &self,
        _: VirtAddr,
        _: usize,
        _: PageFlags,
        _: Arc<SharedDeviceMapping>,
        _: u64,
    ) -> Result<VirtRange, NativeError> {
        match *self {}
    }

    fn read_unrestricted(&self, _: VirtAddr, _: &mut [u8]) -> Result<(), NativeError> {
        match *self {}
    }

    fn swapped_token(&self, _: VirtAddr) -> Option<SwapToken> {
        match *self {}
    }

    fn first_swapped_in(&self, _: VirtRange) -> Option<VirtAddr> {
        match *self {}
    }

    fn first_swapped_page(&self) -> Option<VirtAddr> {
        match *self {}
    }

    fn swapped_bytes(&self) -> u64 {
        match *self {}
    }

    fn resident_bytes(&self) -> u64 {
        match *self {}
    }

    fn scan_private_pages_for_swap(
        &self,
        _: usize,
        _: bool,
        _: usize,
        _: &mut Vec<VirtAddr>,
    ) -> usize {
        match *self {}
    }

    fn swap_out_private_page(
        &self,
        _: VirtAddr,
        _: SwapToken,
        _: &mut [u8],
    ) -> Result<(), NativeError> {
        match *self {}
    }

    fn swap_in_private_page(&self, _: VirtAddr, _: &[u8]) -> Result<SwapToken, NativeError> {
        match *self {}
    }

    fn drain_orphan_swap_tokens(&self, _: &mut Vec<SwapToken>) {
        match *self {}
    }

    fn drain_all_swap_tokens_for_teardown(&self, _: &mut Vec<SwapToken>) {
        match *self {}
    }

    fn serialize_active_slices(&self) {
        match *self {}
    }

    fn serialize_processors(&self, _: u64) {
        match *self {}
    }
}

// SAFETY: uninhabited; there is no user execution to enter or leave.
unsafe impl UserContext for Infallible {
    type Space = Self;
    fn register(&self, _: RegisterId) -> Result<u64, NativeError> {
        match *self {}
    }
    fn set_register(&mut self, _: RegisterId, _: u64) -> Result<(), NativeError> {
        match *self {}
    }
    fn thread_pointer(&self) -> VirtAddr {
        match *self {}
    }
    fn set_thread_pointer(&mut self, _: VirtAddr) -> Result<(), NativeError> {
        match *self {}
    }
    fn extended_state(&self) -> ExtendedState {
        match *self {}
    }
    fn set_extended_state(&mut self, _: &ExtendedState) -> Result<(), NativeError> {
        match *self {}
    }
    fn try_clone(&self) -> Result<Self, NativeError> {
        match *self {}
    }
    fn resume(&mut self, _: &Self) -> Stop {
        match *self {}
    }
}
