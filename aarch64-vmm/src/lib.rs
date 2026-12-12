//! The AArch64 Stage-1 user virtual address space, apart from the machine it
//! runs on.
//!
//! [`Aarch64UserAddressSpace`] owns the backend's whole `hal::vmm::AddressSpace`:
//! the reservation tracker, the lock that serialises page-table mutations, and
//! every walk that builds, rewrites, protects, swaps, or clears a four-level
//! ARMv8-A translation table. What it does not own is the hardware: where
//! `TTBR1_EL1` points, how a physical address is reached, where table and user
//! frames come from, whether `FEAT_BTI` (`GP`) or `FEAT_MTE` (`TAGGED`) are
//! active, and how barriers, instruction-cache maintenance, and inner-shareable
//! TLB invalidations (`tlbi vaale1is`) execute. A [`Machine`] answers those.
//!
//! The bare-metal backend (`helios-aarch64`) reads `TTBR1_EL1`, reaches
//! physical memory through Limine's HHDM, takes table frames from the kernel
//! heap and user frames from the user-memory pool, and issues ARMv8-A barriers
//! and `tlbi` instructions. A host test's machine backs tables and frames with
//! host allocations carrying full pointer provenance so the same page-table
//! code runs under real threads and Miri (`-Zmiri-strict-provenance`, Stacked
//! Borrows, and Tree Borrows).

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

extern crate alloc;

mod address_space;

use core::alloc::Layout;
use core::ptr::NonNull;
use core::sync::atomic::AtomicU64;

use helios_hal::vmm::AddressSpaceError;
use helios_kernel::MemoryOwner;

pub use address_space::{
    AF, AP_KERNEL_RO, AP_KERNEL_RW, AP_MASK, ATTR_INDEX_MASK, Aarch64UserAddressSpace,
    BLOCK_DESCRIPTOR, COW_BIT, DEMAND_ZERO_BIT, GP, PAGE, PAGE_ATTR_DEVICE_INDEX,
    PAGE_ATTR_INDEX_SHIFT, PAGE_ATTR_NORMAL_INDEX, PAGE_ATTR_NORMAL_NC_INDEX,
    PAGE_ATTR_NORMAL_TAGGED_INDEX, PAGE_DESCRIPTOR, PT_ADDR_MASK, PXN, SH_INNER, SWAP_MARKER,
    SWAP_TOKEN_SHIFT, TABLE_DESCRIPTOR, TAGGED_HHDM_BASE, TAGGED_HHDM_SPAN_LIMIT, USER_VA_BASE,
    USER_VA_END, UXN, VALID, demand_zero_descriptor, is_demand_zero_descriptor, swap_descriptor,
    swap_descriptor_token,
};

/// Number of 64-bit descriptors in one 4 KiB ARMv8-A translation table.
pub const ENTRIES_PER_TABLE: usize = 512;

/// One 4 KiB-aligned ARMv8-A Stage-1 translation table of 512 atomic 64-bit
/// descriptors.
///
/// Storing [`AtomicU64`] entries directly avoids type-punning or non-atomic
/// volatile accesses racing lock-free readers (`set_access_flag`,
/// `resolve_demand_zero_fault`, `classify_write_fault`, `is_page_present`,
/// `swapped_token`) and lets walkers project directly to individual slots
/// without ever forming `&PageTable` or `&mut PageTable` over sibling entries.
#[repr(C, align(4096))]
pub struct PageTable {
    entries: [AtomicU64; ENTRIES_PER_TABLE],
}

impl PageTable {
    /// Creates an all-zero (all-invalid) translation table.
    pub const fn new() -> Self {
        Self {
            entries: [const { AtomicU64::new(0) }; ENTRIES_PER_TABLE],
        }
    }

    /// Returns a raw pointer to descriptor `index` within `table` without
    /// forming a reference to the whole table.
    ///
    /// # Safety
    ///
    /// - `table` must point to a live, 4 KiB-aligned [`PageTable`].
    /// - `index` must be `< ENTRIES_PER_TABLE` (`512`).
    #[inline]
    pub unsafe fn slot_ptr(table: *mut Self, index: usize) -> *const AtomicU64 {
        debug_assert!(index < ENTRIES_PER_TABLE);
        // SAFETY: `table` points to a live `PageTable`, so projecting to the
        // `entries` field with `&raw const` stays in bounds without creating
        // an intermediate reference over sibling slots.
        let base = unsafe { (&raw const (*table).entries).cast::<AtomicU64>() };
        // SAFETY: the caller guarantees `index < ENTRIES_PER_TABLE`, so the
        // offset lies inside the 512-entry `entries` array.
        unsafe { base.add(index) }
    }
}

impl Default for PageTable {
    fn default() -> Self {
        Self::new()
    }
}

const _: () = {
    assert!(core::mem::size_of::<PageTable>() == PAGE);
    assert!(core::mem::align_of::<PageTable>() == PAGE);
};

/// What an [`Aarch64UserAddressSpace`] needs from the machine it runs on.
///
/// Physical addresses are `usize` byte addresses matching the 48-bit physical
/// address field (`PT_ADDR_MASK`) stored in ARMv8-A Stage-1 descriptors.
///
/// # Concurrency
///
/// Every method may be called from any processor, with or without the address
/// space's reservation lock held, and none of them may take that lock.
///
/// # Safety
///
/// The address space dereferences the pointers returned by
/// [`Machine::table_pointer`] and [`Machine::frame_pointer`], so an
/// implementation guarantees:
///
/// - for the physical address returned by [`Machine::root_table`] and every
///   physical address returned by [`Machine::allocate_table`],
///   [`Machine::table_pointer`] returns a live, 4 KiB-aligned pointer to a
///   [`PageTable`] whose storage is never reclaimed while the address space
///   lives;
/// - [`Machine::allocate_table`] returns a page-aligned physical address
///   fitting within [`PT_ADDR_MASK`] backed by a zeroed [`PageTable`] nothing
///   else owns;
/// - for every physical address inside a frame or run produced by
///   [`Machine::allocate_frame`], [`Machine::allocate_frame_uninit`],
///   [`Machine::allocate_frame_beside`], or [`Machine::allocate_run`], or
///   named by a caller of `substitute_memory` or `substitute_device`,
///   [`Machine::frame_pointer`] returns a pointer through which those bytes are
///   readable and writable for as long as the frame is not given back;
/// - [`Machine::physical_address`] is the inverse of [`Machine::frame_pointer`].
pub unsafe trait Machine: Send + Sync + 'static {
    /// Physical address of the live level-0 translation table (`TTBR1_EL1`).
    fn root_table(&self) -> usize;

    /// Allocates one zeroed 4 KiB [`PageTable`] frame and returns its physical
    /// address, or `None` when table memory is exhausted.
    fn allocate_table(&self) -> Option<usize>;

    /// Returns a live pointer to the 4 KiB-aligned [`PageTable`] at physical
    /// address `phys`.
    fn table_pointer(&self, phys: usize) -> *mut PageTable;

    /// Returns a live pointer to the byte at physical address `phys`.
    fn frame_pointer(&self, phys: usize) -> *mut u8;

    /// Inverse of [`Machine::frame_pointer`], or `None` if `pointer` does not
    /// belong to the machine's physical memory window.
    fn physical_address(&self, pointer: NonNull<u8>) -> Option<usize>;

    /// Allocates one zeroed 4 KiB user frame on the executing processor.
    fn allocate_frame(&self) -> Result<usize, AddressSpaceError>;

    /// Allocates one uninitialized 4 KiB user frame on the executing processor
    /// (the caller overwrites all `PAGE` bytes before publishing it).
    fn allocate_frame_uninit(&self) -> Result<usize, AddressSpaceError>;

    /// Allocates one uninitialized 4 KiB user frame from the memory node
    /// containing `phys` (the caller overwrites all `PAGE` bytes).
    fn allocate_frame_beside(&self, phys: usize) -> Result<usize, AddressSpaceError>;

    /// Returns a user frame allocated by [`Machine::allocate_frame`],
    /// [`Machine::allocate_frame_uninit`], or [`Machine::allocate_frame_beside`].
    fn free_frame(&self, phys: usize);

    /// Allocates one zeroed, physically contiguous user run with `layout`.
    fn allocate_run(&self, layout: Layout) -> Result<usize, AddressSpaceError>;

    /// Returns a run from [`Machine::allocate_run`] with the layout it was
    /// allocated with.
    fn free_run(&self, phys: usize, layout: Layout);

    /// The owner charged for pages committed on the executing processor.
    fn current_owner(&self) -> MemoryOwner;

    /// Whether `FEAT_BTI` is active so executable user leaves carry `GP`.
    fn bti_enabled(&self) -> bool;

    /// Whether `FEAT_MTE` synchronous allocation-tag checking is active so
    /// `PageFlags::TAGGED` mappings are permitted.
    fn allocation_tags_checking(&self) -> bool;

    /// Cleans D-cache to PoU and invalidates I-cache for `[ptr, ptr + len)`
    /// before exposing newly written instructions through an executable leaf.
    fn make_instructions_coherent(&self, ptr: *const u8, len: usize);

    /// Orders prior writes to frame data before publishing a valid descriptor
    /// (`dmb ishst` on bare metal).
    fn barrier_before_descriptor_write(&self);

    /// Orders a newly written table descriptor before any subsequent walk
    /// (`dsb ishst` on bare metal).
    fn barrier_after_table_write(&self);

    /// Orders newly published valid descriptors before retrying an instruction
    /// or subsequent translation walks (`dsb ishst; isb` on bare metal).
    fn barrier_after_descriptor_write(&self);

    /// Broadcasts inner-shareable TLB invalidations for `pages` consecutive
    /// 4 KiB pages starting at `start`, bracketed by `dsb ishst` and
    /// `dsb ish; isb`.
    fn flush_tlb_pages(&self, start: usize, pages: usize);

    /// Broadcasts inner-shareable TLB invalidations for a sparse set of 4 KiB
    /// page virtual addresses, bracketed by a single `dsb ishst` and
    /// `dsb ish; isb`.
    fn flush_tlb_sparse(&self, pages: &[usize]);
}

/// A [`Machine`] with one address space installed for the whole image, which
/// the kernel's trap-context and runtime hooks reach without holding it.
pub trait InstalledMachine: Machine + Sized {
    /// Returns the image's installed address space.
    fn installed() -> &'static Aarch64UserAddressSpace<Self>;
}
