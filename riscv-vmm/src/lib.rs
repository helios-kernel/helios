//! The RISC-V Sv48 user virtual address space, apart from the machine it runs
//! on.
//!
//! [`RiscvUserAddressSpace`] owns the backend's whole `hal::vmm::AddressSpace`:
//! the reservation tracker, the lock that serialises page-table mutations, and
//! every walk that builds, rewrites, protects, swaps, or clears a four-level
//! Sv48 page table. What it does not own is the hardware: where `satp` points,
//! how a physical address is reached, where table and user frames come from,
//! and how local `sfence.vma`, remote SBI `remote_sfence_vma`, and instruction
//! stream fences (`fence.i` / `remote_fence_i`) execute. A [`Machine`] answers
//! those.
//!
//! The bare-metal backend (`helios-riscv`) adopts Limine's `satp` root table,
//! reaches physical memory through the HHDM, takes table frames from the kernel
//! heap and user frames from the user-memory pool, and issues RISC-V `sfence.vma`
//! and SBI remote fences. A host test's machine backs tables and frames with
//! host allocations carrying full pointer provenance so the same Sv48 page-table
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
    FaultAccess, LEVEL_BITS, LEVELS, PAGE_SHIFT, PAGE_SIZE, PTE_ACCESSED, PTE_COUNT, PTE_COW,
    PTE_DEMAND_ZERO, PTE_DIRTY, PTE_EXECUTE, PTE_FLAGS_MASK, PTE_LEAF_MASK, PTE_PPN_MASK,
    PTE_PPN_SHIFT, PTE_READ, PTE_SWAP, PTE_VALID, PTE_WRITE, RiscvUserAddressSpace, SATP_MODE_MASK,
    SATP_MODE_SHIFT, SATP_MODE_SV48, SATP_PPN_MASK, SV48_PA_BITS, SV48_VA_BITS, USER_VA_BASE,
    USER_VA_END, demand_zero_entry, entry_phys, is_demand_zero_entry, level_index, level_span,
    swap_entry, swap_entry_token,
};

/// One 4 KiB-aligned Sv48 page table of 512 atomic 64-bit PTEs.
///
/// Storing [`AtomicU64`] entries directly avoids type-punning between `u64` and
/// `AtomicU64` and lets walkers project directly to individual slots without
/// ever forming `&PageTable` or `&mut PageTable` over sibling entries.
#[repr(C, align(4096))]
pub struct PageTable {
    entries: [AtomicU64; PTE_COUNT],
}

impl PageTable {
    /// Creates an all-zero (all-invalid) Sv48 page table.
    pub const fn new() -> Self {
        Self {
            entries: [const { AtomicU64::new(0) }; PTE_COUNT],
        }
    }

    /// Returns a raw pointer to PTE `index` within `table` without forming a
    /// reference to the whole table.
    ///
    /// # Safety
    ///
    /// - `table` must point to a live, 4 KiB-aligned [`PageTable`].
    /// - `index` must be `< PTE_COUNT` (`512`).
    #[inline]
    pub unsafe fn slot_ptr(table: *mut Self, index: usize) -> *const AtomicU64 {
        debug_assert!(index < PTE_COUNT);
        // SAFETY: `table` points to a live `PageTable`, so projecting to the
        // `entries` field with `&raw const` stays in bounds without creating
        // an intermediate reference over sibling slots.
        let base = unsafe { (&raw const (*table).entries).cast::<AtomicU64>() };
        // SAFETY: the caller guarantees `index < PTE_COUNT`, so the offset
        // lies inside the 512-entry `entries` array.
        unsafe { base.add(index) }
    }
}

impl Default for PageTable {
    fn default() -> Self {
        Self::new()
    }
}

const _: () = {
    assert!(core::mem::size_of::<PageTable>() == PAGE_SIZE);
    assert!(core::mem::align_of::<PageTable>() == PAGE_SIZE);
};

/// What a [`RiscvUserAddressSpace`] needs from the machine it runs on.
///
/// Physical addresses are `usize` byte addresses fitting within the 56-bit
/// Sv48 physical address space (`PPN` fits in 44 bits, [`SATP_PPN_MASK`]).
///
/// # Concurrency
///
/// Every method may be called from any hart, with or without the address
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
///   fitting within Sv48's 56-bit physical address range backed by a zeroed
///   [`PageTable`] nothing else owns;
/// - for every physical address inside a frame or run produced by
///   [`Machine::allocate_frame`], [`Machine::allocate_frame_uninit`],
///   [`Machine::allocate_frame_beside`], or [`Machine::allocate_run`], or
///   named by a caller of `substitute_memory` or `substitute_device`,
///   [`Machine::frame_pointer`] returns a pointer through which those bytes are
///   readable and writable for as long as the frame is not given back;
/// - [`Machine::physical_address`] is the inverse of [`Machine::frame_pointer`].
pub unsafe trait Machine: Send + Sync + 'static {
    /// Physical address of the live Sv48 root (level-3) page table.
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

    /// Allocates one zeroed 4 KiB user frame on the executing hart.
    fn allocate_frame(&self) -> Result<usize, AddressSpaceError>;

    /// Allocates one uninitialized 4 KiB user frame on the executing hart
    /// (the caller overwrites all `PAGE_SIZE` bytes before publishing it).
    fn allocate_frame_uninit(&self) -> Result<usize, AddressSpaceError>;

    /// Allocates one uninitialized 4 KiB user frame from the memory node
    /// containing `phys` (the caller overwrites all `PAGE_SIZE` bytes).
    fn allocate_frame_beside(&self, phys: usize) -> Result<usize, AddressSpaceError>;

    /// Returns a user frame allocated by [`Machine::allocate_frame`],
    /// [`Machine::allocate_frame_uninit`], or [`Machine::allocate_frame_beside`].
    fn free_frame(&self, phys: usize);

    /// Allocates one zeroed, physically contiguous user run with `layout`.
    fn allocate_run(&self, layout: Layout) -> Result<usize, AddressSpaceError>;

    /// Returns a run from [`Machine::allocate_run`] with the layout it was
    /// allocated with.
    fn free_run(&self, phys: usize, layout: Layout);

    /// The owner charged for pages committed on the executing hart.
    fn current_owner(&self) -> MemoryOwner;

    /// Drops this hart's cached translation for the page containing `virt`
    /// (`sfence.vma {virt}, zero`).
    fn fence_local_page(&self, virt: usize);

    /// Drops every cached leaf and non-leaf translation on this hart
    /// (`sfence.vma zero, zero`).
    fn fence_local_all(&self);

    /// Broadcasts an SBI `remote_sfence_vma` range fence for `[start, start +
    /// byte_len)` to every other online hart and waits until all acknowledge.
    fn remote_sfence_vma(&self, start: usize, byte_len: usize);

    /// Fences every hart's instruction stream (`fence.i` + remote SBI
    /// `remote_fence_i`) before exposing newly written instructions through an
    /// executable leaf.
    fn fence_instruction_streams(&self);
}

/// A [`Machine`] with one address space installed for the whole image, which
/// the kernel's trap-context and runtime hooks reach without holding it.
pub trait InstalledMachine: Machine + Sized {
    /// Returns the image's installed address space.
    fn installed() -> &'static RiscvUserAddressSpace<Self>;
}
