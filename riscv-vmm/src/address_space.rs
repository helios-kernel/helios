//! RISC-V Sv48 user virtual address space over a [`Machine`]'s page tables.
//!
//! Reservations live in `[USER_VA_BASE..USER_VA_END)`, a 32 TiB window in the
//! lower canonical half (Sv48 root entries `64..128`), clear of Limine's
//! higher-half direct map and kernel image.
//!
//! # Concurrency contract
//!
//! Every page-table mutation runs while holding the `state` mutex, serialising
//! intermediate-table allocations, leaf rewrites, unmaps, protection changes,
//! relocations, substitutions, and CoW breaks. Lock-free walks
//! (`resolve_spurious_fault`, `resolve_demand_zero_fault`, `classify_write_fault`,
//! `is_page_present`, `swapped_token`, `commit_demand_page`) read and update
//! [`AtomicU64`] PTEs via [`PageTable::slot_ptr`] without taking `state`:
//! intermediate tables are never freed while the address space lives and are
//! published with `Release` stores pairing with `Acquire` loads.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::alloc::Layout;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicU64, Ordering};

use helios_hal::device::{DeviceRegion, DeviceRegionAttributes, DmaPlacement};
use helios_hal::iommu::PhysicalRange;
use helios_hal::pmm::PhysFrame;
use helios_hal::vmm::{
    AddressSpace, AddressSpaceError, CowImageId, DetachedPage, PageAge, PageFlags, PutBackError,
    SwapToken, Translation, VirtAddr, VirtRange,
};
use helios_kernel::{
    CowImageTable, InstalledAddressSpace, MemoryOwner, ReservationLookup, ReservationTracker,
    SwapLeafFormat, SwapSpace, VaCursor, WriteFaultAction, ranges_outside, validate_range,
};
use spin::Mutex;

use crate::{InstalledMachine, Machine, PageTable};

/// Log2 of the 4 KiB Sv48 page size.
pub const PAGE_SHIFT: u32 = 12;
/// 4 KiB Sv48 page size.
pub const PAGE_SIZE: usize = 1 << PAGE_SHIFT;
/// Number of 64-bit PTEs per 4 KiB Sv48 page table.
pub const PTE_COUNT: usize = 512;
/// Bytes one leaf table maps: 512 four-kilobyte pages.
const LEAF_TABLE_SPAN: usize = PAGE_SIZE * PTE_COUNT;
/// Address bits resolved per Sv48 level.
pub const LEVEL_BITS: u32 = 9;
/// Sv48 resolves a virtual address through four page-table levels: level 3
/// (root) down to level 0 (leaf).
pub const LEVELS: usize = 4;
/// Sv48 canonical virtual address width in bits.
pub const SV48_VA_BITS: u32 = 48;
/// Sv48 physical address width in bits (44-bit PPN + 12-bit offset).
pub const SV48_PA_BITS: u32 = 56;

/// Valid bit (`V`, bit 0).
pub const PTE_VALID: u64 = 1 << 0;
/// Read permission (`R`, bit 1).
pub const PTE_READ: u64 = 1 << 1;
/// Write permission (`W`, bit 2).
pub const PTE_WRITE: u64 = 1 << 2;
/// Execute permission (`X`, bit 3).
pub const PTE_EXECUTE: u64 = 1 << 3;
/// Accessed flag (`A`, bit 6).
pub const PTE_ACCESSED: u64 = 1 << 6;
/// Dirty flag (`D`, bit 7).
pub const PTE_DIRTY: u64 = 1 << 7;
/// RSW bit 0 (bit 8) reserved for supervisor software by the RISC-V Privileged
/// Spec, marking a valid read-only copy-on-write leaf backed by a shared image
/// frame in `cow_images`.
pub const PTE_COW: u64 = 1 << 8;
/// RSW bit 1 (bit 9) reserved for supervisor software by the RISC-V Privileged
/// Spec, marking an invalid leaf (`PTE_VALID == 0`) as a swap entry.
pub const PTE_SWAP: u64 = 1 << 9;
/// Software bit 54 (above the 44-bit Sv48 PPN field `[53:10]`) marking an
/// invalid (`PTE_VALID == 0`, `PTE_SWAP == 0`) demand-zero leaf whose zeroed
/// frame is materialized lock-free on first access.
pub const PTE_DEMAND_ZERO: u64 = 1 << 54;
/// Bit shift of the 44-bit physical page number (PPN) inside an Sv48 PTE.
pub const PTE_PPN_SHIFT: u32 = 10;
/// Mask of the 44-bit PPN field inside an Sv48 PTE (bits `[53:10]`).
pub const PTE_PPN_MASK: u64 = SATP_PPN_MASK << PTE_PPN_SHIFT;
/// Mask of the low 10 PTE flag/RSW bits (`[9:0]`).
pub const PTE_FLAGS_MASK: u64 = (1 << PTE_PPN_SHIFT) - 1;
/// Mask of the leaf permission bits (`R | W | X`).
pub const PTE_LEAF_MASK: u64 = PTE_READ | PTE_WRITE | PTE_EXECUTE;

/// Bit shift of the `MODE` field in `satp`.
pub const SATP_MODE_SHIFT: u32 = 60;
/// Mask of the `MODE` field in `satp`.
pub const SATP_MODE_MASK: u64 = 0xf << SATP_MODE_SHIFT;
/// `satp.MODE = 9` (Sv48).
pub const SATP_MODE_SV48: u64 = 9 << SATP_MODE_SHIFT;
/// Mask of the 44-bit PPN field in `satp` (and shifted Sv48 PTEs).
pub const SATP_PPN_MASK: u64 = (1 << 44) - 1;

const GIB: usize = 1 << 30;
/// Bytes one root-level leaf maps in Sv48: 512 GiB.
const KERNEL_IDENTITY_BYTES: usize = 1 << (PAGE_SHIFT + LEVEL_BITS * (LEVELS as u32 - 1));

/// Start of the 32 TiB user-VA window in the lower canonical half (Sv48 root
/// entries `64..128`).
pub const USER_VA_BASE: usize = 0x0000_2000_0000_0000;
/// End of the 32 TiB user-VA window.
pub const USER_VA_END: usize = 0x0000_4000_0000_0000;

/// Maximum sparse pages buffered before issuing one batched shootdown.
const TLB_DECOMMIT_BATCH_PAGES: usize = 128;

/// Extracts the 9-bit page-table index for `virt` at Sv48 `level` (`0..4`).
pub const fn level_index(virt: usize, level: usize) -> usize {
    (virt >> (PAGE_SHIFT + LEVEL_BITS * level as u32)) & (PTE_COUNT - 1)
}

/// Returns the byte span covered by one entry at Sv48 `level` (`0..4`).
pub const fn level_span(level: usize) -> usize {
    1 << (PAGE_SHIFT + LEVEL_BITS * level as u32)
}

/// Extracts the physical address encoded in the 44-bit PPN field of an Sv48
/// PTE, masking out bits `[63:54]`.
pub const fn entry_phys(entry: u64) -> usize {
    (((entry >> PTE_PPN_SHIFT) & SATP_PPN_MASK) << PAGE_SHIFT) as usize
}

/// Returns `true` when `phys` is page-aligned and fits inside Sv48's 56-bit
/// physical address space.
const fn phys_fits_sv48(phys: usize) -> bool {
    phys.is_multiple_of(PAGE_SIZE) && ((phys as u64) >> PAGE_SHIFT) <= SATP_PPN_MASK
}

/// Encodes desired leaf permission bits into an invalid demand-zero PTE.
pub const fn demand_zero_entry(pte_flags: u64) -> u64 {
    PTE_DEMAND_ZERO | (pte_flags & PTE_LEAF_MASK)
}

/// Returns `true` when `entry` is an invalid demand-zero PTE.
pub const fn is_demand_zero_entry(entry: u64) -> bool {
    entry & (PTE_VALID | PTE_SWAP) == 0 && entry & PTE_DEMAND_ZERO != 0
}

/// Encodes `token` into an invalid Sv48 leaf: `PTE_SWAP` set with `V` clear and
/// the 32-bit token in bits `[41:10]`.
pub const fn swap_entry(token: SwapToken) -> u64 {
    PTE_SWAP | ((token.raw() as u64) << PTE_PPN_SHIFT)
}

/// Decodes the swap token an entry carries, or `None` for a valid leaf, an
/// empty entry, a demand-zero leaf, or anything else that is not a valid swap
/// entry.
pub const fn swap_entry_token(entry: u64) -> Option<SwapToken> {
    if entry & (PTE_VALID | PTE_SWAP) != PTE_SWAP {
        return None;
    }
    let token = entry >> PTE_PPN_SHIFT;
    if token > u32::MAX as u64 {
        return None;
    }
    SwapToken::new(token as u32)
}

const _: () = {
    assert!(SV48_VA_BITS == PAGE_SHIFT + LEVEL_BITS * LEVELS as u32);
    assert!(SV48_PA_BITS == 56);
    assert!(KERNEL_IDENTITY_BYTES == 512 * GIB);
    assert!(USER_VA_BASE >= KERNEL_IDENTITY_BYTES);
    assert!(USER_VA_BASE.is_multiple_of(KERNEL_IDENTITY_BYTES));
    assert!(USER_VA_END > USER_VA_BASE);
    assert!(USER_VA_END.is_multiple_of(KERNEL_IDENTITY_BYTES));
    assert!(USER_VA_END <= 1 << (SV48_VA_BITS - 1));
    assert!(USER_VA_END - USER_VA_BASE >= 2 * 1000 * (4 * GIB + 32 * (1 << 20)));
};

const _: () = {
    assert!(PTE_SWAP & PTE_COW == 0);
    let (Some(one), Some(largest)) = (SwapToken::new(1), SwapToken::new(u32::MAX)) else {
        panic!("1 and u32::MAX are valid swap tokens");
    };
    match swap_entry_token(swap_entry(one)) {
        Some(token) => assert!(token.raw() == 1),
        None => panic!("token 1 does not survive the swap entry encoding"),
    }
    match swap_entry_token(swap_entry(largest)) {
        Some(token) => assert!(token.raw() == u32::MAX),
        None => panic!("the largest token does not survive the swap entry encoding"),
    }
    assert!(swap_entry(one) & PTE_VALID == 0);
    assert!(swap_entry(largest) & ((1 << PTE_PPN_SHIFT) - 1) == PTE_SWAP);
    assert!(swap_entry(largest) >> (PTE_PPN_SHIFT + SwapToken::BITS) == 0);
    assert!(swap_entry_token(0).is_none());
    assert!(swap_entry_token(swap_entry(one) | PTE_VALID).is_none());
    assert!(
        swap_entry_token(PTE_VALID | PTE_READ | PTE_WRITE | PTE_ACCESSED | PTE_DIRTY).is_none()
    );
    assert!(swap_entry_token(PTE_COW | (1 << PTE_PPN_SHIFT)).is_none());
    assert!(swap_entry_token(PTE_SWAP).is_none());
    assert!(swap_entry_token(PTE_SWAP | (1 << (PTE_PPN_SHIFT + SwapToken::BITS))).is_none());
    assert!(PTE_DEMAND_ZERO & PTE_FLAGS_MASK == 0);
    assert!(PTE_DEMAND_ZERO & PTE_PPN_MASK == 0);
    let dz = demand_zero_entry(PTE_READ | PTE_WRITE);
    assert!(is_demand_zero_entry(dz));
    assert!(dz & PTE_VALID == 0);
    assert!(swap_entry_token(dz).is_none());
    assert!(!is_demand_zero_entry(swap_entry(one)));
    assert!(!is_demand_zero_entry(0));
    // Verify `entry_phys` masks out bits [63:54].
    assert!(entry_phys((0x2000u64 >> PAGE_SHIFT) << PTE_PPN_SHIFT | PTE_DEMAND_ZERO) == 0x2000);
};

/// The access a page fault was raised for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultAccess {
    /// Load page fault.
    Load,
    /// Store / AMO page fault.
    Store,
    /// Instruction fetch page fault.
    Fetch,
}

impl FaultAccess {
    /// The permission bit a leaf must grant for this access to be allowed.
    const fn permission(self) -> u64 {
        match self {
            Self::Load => PTE_READ,
            Self::Store => PTE_WRITE,
            Self::Fetch => PTE_EXECUTE,
        }
    }

    /// The flags a hart without hardware A/D updates (Svade) faults on until
    /// software sets them: accessed for every access, dirty for a store.
    const fn tracked_flags(self) -> u64 {
        match self {
            Self::Store => PTE_ACCESSED | PTE_DIRTY,
            Self::Load | Self::Fetch => PTE_ACCESSED,
        }
    }
}

struct AddressSpaceState {
    reservations: ReservationTracker,
    cow_images: CowImageTable,
}

impl AddressSpaceState {
    const fn new() -> Self {
        Self {
            reservations: ReservationTracker::new(),
            cow_images: CowImageTable::new(),
        }
    }
}

/// Owned Sv48 user address space over machine `M`.
pub struct RiscvUserAddressSpace<M> {
    machine: M,
    va_cursor: VaCursor,
    state: Mutex<AddressSpaceState>,
    /// Shared swap bookkeeping: swap-out ordering, frame lifecycle, rollback,
    /// orphan queue, and ageing walk. This crate supplies the Sv48 leaf
    /// encoding and TLB invalidation via [`SwapLeafFormat`].
    ///
    /// Lock order is `state` then `swap`'s orphan list; the drain takes only
    /// the orphan list.
    swap: SwapSpace,
}

#[derive(Clone, Copy)]
struct RelocationPage {
    virt: usize,
    old_phys: usize,
    old_entry: u64,
    new_phys: usize,
}

#[derive(Clone, Copy)]
enum UnmapLeaf {
    Present(u64),
    DemandZero,
}

#[derive(Clone, Copy)]
enum ProtectLeaf {
    Swapped,
    DemandZero(u64),
    Present(u64),
}

impl<M: Machine> RiscvUserAddressSpace<M> {
    /// Creates a new Sv48 user address space over `machine`.
    pub fn new(machine: M) -> Self {
        Self {
            machine,
            va_cursor: VaCursor::new(USER_VA_BASE, USER_VA_END),
            state: Mutex::new(AddressSpaceState::new()),
            swap: SwapSpace::new(),
        }
    }

    /// Returns a reference to the underlying [`Machine`].
    pub fn machine(&self) -> &M {
        &self.machine
    }

    /// Where `frame` appears in the kernel's own map.
    pub fn kernel_alias(&self, frame: PhysFrame) -> VirtAddr {
        VirtAddr::new(self.machine.frame_pointer(frame.phys_addr()).addr())
    }

    /// Resolves a page fault the hardware raised on a leaf that is valid and
    /// grants `access` (e.g., Svade A/D fault or stale cached invalid entry).
    ///
    /// Runs lock-free in trap context, racing writers with an atomic CAS loop.
    pub fn resolve_spurious_fault(&self, addr: VirtAddr, access: FaultAccess) -> bool {
        let virt = addr.page_floor().raw();
        if !(USER_VA_BASE..USER_VA_END).contains(&virt) {
            return false;
        }
        let Some(entry_ptr) = self.leaf_entry(virt) else {
            return false;
        };
        // SAFETY: `leaf_entry` walked live tables, which are never freed while
        // the address space lives, to an aligned `AtomicU64` entry.
        let leaf = unsafe { &*entry_ptr };
        let wanted = access.tracked_flags();
        let mut entry = leaf.load(Ordering::Acquire);
        loop {
            if entry & PTE_VALID == 0 || entry & access.permission() == 0 {
                return false;
            }
            if entry & wanted == wanted {
                break;
            }
            match leaf.compare_exchange(entry, entry | wanted, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(changed) => entry = changed,
            }
        }
        self.machine.fence_local_all();
        true
    }

    fn free_cow_batches(&self, batches: Vec<Box<[PhysFrame]>>) {
        for frames in batches {
            for frame in frames.iter() {
                self.machine.free_frame(frame.phys_addr());
            }
        }
    }

    /// Lock-free classification of a store page fault on a user virtual address.
    pub fn classify_write_fault(&self, addr: VirtAddr) -> WriteFaultAction {
        let virt = addr.page_floor().raw();
        if !(USER_VA_BASE..USER_VA_END).contains(&virt) {
            return WriteFaultAction::Unhandled;
        }
        let Some((_, entry)) = self.translate_4k(virt) else {
            return WriteFaultAction::Unhandled;
        };
        if entry & PTE_COW != 0 {
            return WriteFaultAction::CopyOnWrite;
        }
        if entry & PTE_WRITE != 0 {
            return WriteFaultAction::StaleTlb;
        }
        WriteFaultAction::Unhandled
    }

    /// Lock-free check of whether `addr` lies in the user window and its leaf
    /// PTE is currently valid.
    pub fn is_page_present(&self, addr: VirtAddr) -> bool {
        let virt = addr.page_floor().raw();
        if !(USER_VA_BASE..USER_VA_END).contains(&virt) {
            return false;
        }
        self.translate_4k(virt).is_some()
    }

    /// Flushes this hart's local TLB entry for the page containing `addr`.
    pub fn invalidate_local_page(&self, addr: VirtAddr) {
        self.machine.fence_local_page(addr.page_floor().raw());
    }

    fn flush_tlb_pages(&self, start: usize, pages: usize) {
        if pages == 0 {
            return;
        }
        for page in 0..pages {
            self.machine.fence_local_page(start + page * PAGE_SIZE);
        }
        self.machine.remote_sfence_vma(start, pages * PAGE_SIZE);
    }

    fn device_pte(attributes: DeviceRegionAttributes) -> u64 {
        if attributes.writable {
            PTE_READ | PTE_WRITE
        } else {
            PTE_READ
        }
    }

    fn free_pinned_run(&self, phys: usize, bytes: usize, align: usize) {
        let layout = Layout::from_size_align(bytes, align)
            .unwrap_or_else(|_| panic!("RISC-V pinned run has an invalid layout"));
        self.machine.free_run(phys, layout);
    }

    fn carve_reservation(&self, byte_len: usize) -> Option<VirtRange> {
        self.state
            .lock()
            .reservations
            .reuse_free_range(byte_len)
            .or_else(|| self.va_cursor.carve(byte_len))
    }

    fn root_table(&self) -> *mut PageTable {
        self.machine.table_pointer(self.machine.root_table())
    }

    /// The table `table[index]` points at, building it first when empty.
    ///
    /// # Safety
    ///
    /// `table` is a live, 4 KiB-aligned [`PageTable`], `index < PTE_COUNT`, and
    /// the caller holds `self.state`.
    unsafe fn ensure_intermediate(
        &self,
        table: *mut PageTable,
        index: usize,
    ) -> Result<*mut PageTable, AddressSpaceError> {
        // SAFETY: caller guarantees `table` is live and `index < PTE_COUNT`.
        let slot = unsafe { PageTable::slot_ptr(table, index) };
        // SAFETY: `slot` is an aligned `AtomicU64` entry of a live page table.
        let pte = unsafe { &*slot };
        let entry = pte.load(Ordering::Acquire);
        if entry & PTE_VALID != 0 {
            assert!(
                entry & PTE_LEAF_MASK == 0,
                "Sv48 user-VA index {index:#x} collides with a leaf mapping ({entry:#x})"
            );
            return Ok(self.machine.table_pointer(entry_phys(entry)));
        }
        let phys = self
            .machine
            .allocate_table()
            .ok_or(AddressSpaceError::PageTableExhausted)?;
        assert!(
            phys_fits_sv48(phys),
            "Sv48 page-table frame {phys:#x} is misaligned or outside 56-bit PA space"
        );
        let new_entry = (((phys as u64) >> PAGE_SHIFT) << PTE_PPN_SHIFT) | PTE_VALID;
        // Release store publishes the freshly zeroed child table before any
        // lock-free `leaf_entry` walk can follow this entry.
        pte.store(new_entry, Ordering::Release);
        Ok(self.machine.table_pointer(phys))
    }

    /// Pointer to the leaf PTE for `virt`, allocating any missing intermediate
    /// tables. Caller holds `self.state`.
    fn ensure_leaf_entry(&self, virt: usize) -> Result<*const AtomicU64, AddressSpaceError> {
        let leaf_table = self.ensure_leaf_table(virt)?;
        let slot_index = level_index(virt, 0);
        // SAFETY: `leaf_table` is a live level-0 `PageTable` and
        // `slot_index < PTE_COUNT`.
        Ok(unsafe { PageTable::slot_ptr(leaf_table, slot_index) })
    }

    /// Builds every table level above the leaf for `virt`, returning the
    /// level-0 leaf [`PageTable`]. Caller holds `self.state`.
    fn ensure_leaf_table(&self, virt: usize) -> Result<*mut PageTable, AddressSpaceError> {
        let mut table = self.root_table();
        for level in (1..LEVELS).rev() {
            // SAFETY: `table` is a live `PageTable`, `level_index < PTE_COUNT`,
            // and caller holds `self.state`.
            table = unsafe { self.ensure_intermediate(table, level_index(virt, level))? };
        }
        Ok(table)
    }

    /// Pointer to the leaf PTE for `virt`, or `None` when any intermediate
    /// table above it was never built. Lock-free by construction.
    fn leaf_entry(&self, virt: usize) -> Option<*const AtomicU64> {
        let mut table = self.root_table();
        for level in (1..LEVELS).rev() {
            let index = level_index(virt, level);
            // SAFETY: `table` is the root or a table named by a valid entry
            // (intermediate tables are never freed), and `index < PTE_COUNT`.
            let slot = unsafe { PageTable::slot_ptr(table, index) };
            // SAFETY: `slot` is an aligned `AtomicU64` entry of a live table;
            // `Acquire` pairs with `ensure_intermediate`'s `Release` store.
            let entry = unsafe { &*slot }.load(Ordering::Acquire);
            if entry & PTE_VALID == 0 {
                return None;
            }
            assert!(
                entry & PTE_LEAF_MASK == 0,
                "Sv48 user VA {virt:#x} resolves through a leaf mapping at level {level}"
            );
            table = self.machine.table_pointer(entry_phys(entry));
        }
        let leaf_index = level_index(virt, 0);
        // SAFETY: `table` is a live level-0 `PageTable` and `leaf_index < PTE_COUNT`.
        Some(unsafe { PageTable::slot_ptr(table, leaf_index) })
    }

    /// Unmaps every page of `virt` a demand commit mapped, leaving untouched
    /// pages alone.
    fn unmap_demand_pages(&self, virt: VirtRange) {
        let mut batch = [(0usize, 0u64); TLB_DECOMMIT_BATCH_PAGES];
        let mut batch_count = 0;
        for offset in (0..virt.byte_len).step_by(PAGE_SIZE) {
            let page = virt.start.raw() + offset;
            let entry = match self.unmap_4k_no_flush(page) {
                Ok(UnmapLeaf::Present(entry)) => entry,
                Ok(UnmapLeaf::DemandZero) | Err(_) => continue,
            };
            batch[batch_count] = (page, entry);
            batch_count += 1;
            if batch_count == TLB_DECOMMIT_BATCH_PAGES {
                self.flush_and_dealloc_sparse(&batch[..batch_count]);
                batch_count = 0;
            }
        }
        if batch_count != 0 {
            self.flush_and_dealloc_sparse(&batch[..batch_count]);
        }
    }

    fn map_4k_no_flush(
        &self,
        virt: usize,
        phys: usize,
        flags: u64,
    ) -> Result<(), AddressSpaceError> {
        if !phys_fits_sv48(phys) {
            return Err(AddressSpaceError::Misaligned);
        }
        let entry_ptr = self.ensure_leaf_entry(virt)?;
        // SAFETY: `entry_ptr` points to a live aligned `AtomicU64` leaf PTE
        // and caller holds `self.state`.
        let leaf = unsafe { &*entry_ptr };
        let entry = leaf.load(Ordering::Acquire);
        if entry & PTE_VALID != 0 || is_demand_zero_entry(entry) {
            return Err(AddressSpaceError::Overlap);
        }
        let ppn = (phys as u64) >> PAGE_SHIFT;
        leaf.store(
            (ppn << PTE_PPN_SHIFT) | flags | PTE_VALID | PTE_ACCESSED | PTE_DIRTY,
            Ordering::Release,
        );
        Ok(())
    }

    fn map_demand_zero_pages(
        &self,
        virt: VirtRange,
        pte_flags: u64,
    ) -> Result<(), AddressSpaceError> {
        let marker = demand_zero_entry(pte_flags);
        let start = virt.start.raw();
        let end = start
            .checked_add(virt.byte_len)
            .unwrap_or_else(|| panic!("Sv48 user VA range {virt:?} overflows"));
        let mut cursor = start;
        let mut marked_pages = 0usize;

        while cursor < end {
            let block_start = cursor & !(LEAF_TABLE_SPAN - 1);
            let block_end = block_start.saturating_add(LEAF_TABLE_SPAN).min(end);
            let leaf_table = match self.ensure_leaf_table(cursor) {
                Ok(table) => table,
                Err(error) => {
                    self.rollback_partial_demand_zero(start, marked_pages);
                    return Err(error);
                }
            };
            let first_slot = (cursor - block_start) / PAGE_SIZE;
            let page_count = (block_end - cursor) / PAGE_SIZE;
            for offset in 0..page_count {
                let slot_index = first_slot + offset;
                // SAFETY: `leaf_table` is a live 4 KiB-aligned level-0 table
                // and `slot_index < PTE_COUNT`.
                let entry_ptr = unsafe { PageTable::slot_ptr(leaf_table, slot_index) };
                // SAFETY: `entry_ptr` is an aligned `AtomicU64` leaf PTE under `state`.
                let leaf = unsafe { &*entry_ptr };
                if leaf.load(Ordering::Acquire) != 0 {
                    self.rollback_partial_demand_zero(start, marked_pages);
                    return Err(AddressSpaceError::Overlap);
                }
                leaf.store(marker, Ordering::Release);
                marked_pages += 1;
            }
            cursor = block_end;
        }
        Ok(())
    }

    fn rollback_partial_demand_zero(&self, start: usize, marked_pages: usize) {
        if marked_pages == 0 {
            return;
        }
        self.unmap_demand_pages(VirtRange::new(
            VirtAddr::new(start),
            marked_pages * PAGE_SIZE,
        ));
    }

    fn count_present_private_bytes(&self, virt: VirtRange) -> u64 {
        let mut pages = 0u64;
        for offset in (0..virt.byte_len).step_by(PAGE_SIZE) {
            if let Some(entry_ptr) = self.leaf_entry(virt.start.raw() + offset) {
                // SAFETY: `leaf_entry` walked live tables to an aligned entry.
                let entry = unsafe { &*entry_ptr }.load(Ordering::Acquire);
                if entry & PTE_VALID != 0 && entry & PTE_COW == 0 {
                    pages += 1;
                }
            }
        }
        pages * PAGE_SIZE as u64
    }

    /// Lock-free resolution of a page fault on a demand-zero leaf.
    pub fn resolve_demand_zero_fault(
        &self,
        addr: VirtAddr,
        access: FaultAccess,
    ) -> Result<bool, AddressSpaceError> {
        let page_va = addr.page_floor();
        if !(USER_VA_BASE..USER_VA_END).contains(&page_va.raw()) {
            return Ok(false);
        }
        let Some(entry_ptr) = self.leaf_entry(page_va.raw()) else {
            return Ok(false);
        };
        // SAFETY: `leaf_entry` walked live tables that are never freed while
        // the address space lives to an aligned `AtomicU64` entry.
        let leaf = unsafe { &*entry_ptr };
        let mut raw = leaf.load(Ordering::Acquire);
        if !is_demand_zero_entry(raw) {
            return Ok(false);
        }
        if raw & access.permission() == 0 {
            return Ok(false);
        }

        let phys = self.machine.allocate_frame()?;
        if !phys_fits_sv48(phys) {
            self.machine.free_frame(phys);
            return Err(AddressSpaceError::Misaligned);
        }
        let ppn = (phys as u64) >> PAGE_SHIFT;
        let mut icache_fenced = false;
        if raw & PTE_EXECUTE != 0 {
            self.machine.fence_instruction_streams();
            icache_fenced = true;
        }

        loop {
            let perms = raw & PTE_LEAF_MASK;
            let valid = (ppn << PTE_PPN_SHIFT) | perms | PTE_VALID | PTE_ACCESSED | PTE_DIRTY;
            match leaf.compare_exchange(raw, valid, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    self.machine.fence_local_page(page_va.raw());
                    return Ok(true);
                }
                Err(observed) => {
                    if is_demand_zero_entry(observed) {
                        if observed & access.permission() == 0 {
                            self.machine.free_frame(phys);
                            return Ok(false);
                        }
                        if observed & PTE_EXECUTE != 0 && !icache_fenced {
                            self.machine.fence_instruction_streams();
                            icache_fenced = true;
                        }
                        raw = observed;
                        continue;
                    }
                    self.machine.free_frame(phys);
                    if observed & PTE_VALID != 0 {
                        self.machine.fence_local_page(page_va.raw());
                        return Ok(true);
                    }
                    return Ok(false);
                }
            }
        }
    }

    fn unmap_4k_no_flush(&self, virt: usize) -> Result<UnmapLeaf, AddressSpaceError> {
        let entry_ptr = self
            .leaf_entry(virt)
            .ok_or(AddressSpaceError::NotCommitted)?;
        // SAFETY: `entry_ptr` points to a live `AtomicU64` leaf PTE and caller
        // holds `self.state`.
        let leaf = unsafe { &*entry_ptr };
        let mut entry = leaf.load(Ordering::Acquire);
        loop {
            if is_demand_zero_entry(entry) {
                match leaf.compare_exchange_weak(entry, 0, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => return Ok(UnmapLeaf::DemandZero),
                    Err(observed) => {
                        entry = observed;
                        continue;
                    }
                }
            }
            if entry & PTE_VALID == 0 {
                return Err(AddressSpaceError::NotCommitted);
            }
            let prev = leaf.swap(0, Ordering::AcqRel);
            return Ok(UnmapLeaf::Present(prev));
        }
    }

    /// Updates a leaf's protection bits without flushing the TLB.
    fn protect_4k_no_flush(
        &self,
        virt: usize,
        flags: u64,
    ) -> Result<ProtectLeaf, AddressSpaceError> {
        let entry_ptr = self
            .leaf_entry(virt)
            .ok_or(AddressSpaceError::NotCommitted)?;
        // SAFETY: `entry_ptr` points to a live `AtomicU64` leaf PTE and caller
        // holds `self.state`.
        let leaf = unsafe { &*entry_ptr };
        let new_dz = demand_zero_entry(flags);
        let mut old_entry = leaf.load(Ordering::Acquire);
        loop {
            if old_entry & PTE_VALID == 0 {
                if swap_entry_token(old_entry).is_some() {
                    return Ok(ProtectLeaf::Swapped);
                }
                if is_demand_zero_entry(old_entry) {
                    match leaf.compare_exchange_weak(
                        old_entry,
                        new_dz,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => return Ok(ProtectLeaf::DemandZero(old_entry)),
                        Err(observed) => {
                            old_entry = observed;
                            continue;
                        }
                    }
                }
                return Err(AddressSpaceError::NotCommitted);
            }
            let ppn_bits = old_entry & PTE_PPN_MASK;
            let effective_flags = if old_entry & PTE_COW != 0 {
                (flags & !PTE_WRITE) | PTE_COW
            } else {
                flags
            };
            let updated = ppn_bits | effective_flags | PTE_VALID | PTE_ACCESSED | PTE_DIRTY;
            match leaf.compare_exchange_weak(
                old_entry,
                updated,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(ProtectLeaf::Present(old_entry)),
                Err(observed) => old_entry = observed,
            }
        }
    }

    fn replace_4k_no_flush(&self, virt: usize, new_entry: u64) -> Result<u64, AddressSpaceError> {
        let entry_ptr = self
            .leaf_entry(virt)
            .ok_or(AddressSpaceError::NotCommitted)?;
        // SAFETY: `entry_ptr` points to a live `AtomicU64` leaf PTE and caller
        // holds `self.state`.
        let leaf = unsafe { &*entry_ptr };
        let old_entry = leaf.load(Ordering::Acquire);
        if old_entry & PTE_VALID == 0 {
            return Err(AddressSpaceError::NotCommitted);
        }
        leaf.store(new_entry, Ordering::Release);
        Ok(old_entry)
    }

    fn translate_4k(&self, virt: usize) -> Option<(usize, u64)> {
        let entry_ptr = self.leaf_entry(virt)?;
        // SAFETY: `entry_ptr` points to a live `AtomicU64` leaf PTE; acquire
        // ordering pairs with publishing `Release` stores.
        let entry = unsafe { &*entry_ptr }.load(Ordering::Acquire);
        if entry & PTE_VALID == 0 || entry & PTE_LEAF_MASK == 0 {
            return None;
        }
        Some((entry_phys(entry), entry))
    }

    fn build_relocation_plan(
        &self,
        virt: VirtRange,
    ) -> Result<Vec<RelocationPage>, AddressSpaceError> {
        let mut pages: Vec<RelocationPage> = Vec::new();
        for offset in (0..virt.byte_len).step_by(PAGE_SIZE) {
            let virt_addr = virt.start.raw() + offset;
            let Some(entry_ptr) = self.leaf_entry(virt_addr) else {
                for page in pages {
                    self.machine.free_frame(page.new_phys);
                }
                return Err(AddressSpaceError::NotCommitted);
            };
            // SAFETY: `leaf_entry` walked live tables under `state`.
            let old_entry = unsafe { &*entry_ptr }.load(Ordering::Acquire);
            if is_demand_zero_entry(old_entry) {
                continue;
            }
            if old_entry & PTE_VALID == 0 || old_entry & PTE_LEAF_MASK == 0 {
                for page in pages {
                    self.machine.free_frame(page.new_phys);
                }
                return Err(AddressSpaceError::NotCommitted);
            }
            if old_entry & PTE_COW != 0 {
                continue;
            }
            let old_phys = entry_phys(old_entry);
            let new_phys = match self.machine.allocate_frame_beside(old_phys) {
                Ok(phys) => phys,
                Err(error) => {
                    for page in pages {
                        self.machine.free_frame(page.new_phys);
                    }
                    return Err(error);
                }
            };
            if !phys_fits_sv48(new_phys) {
                self.machine.free_frame(new_phys);
                for page in pages {
                    self.machine.free_frame(page.new_phys);
                }
                return Err(AddressSpaceError::Misaligned);
            }
            let src = self.machine.frame_pointer(old_phys).cast_const();
            let dst = self.machine.frame_pointer(new_phys);
            // SAFETY: `old_phys` is a live committed frame and `new_phys` is a
            // freshly allocated disjoint `PAGE_SIZE` frame, both reachable
            // through `Machine::frame_pointer`.
            unsafe {
                ptr::copy_nonoverlapping(src, dst, PAGE_SIZE);
            }
            pages.push(RelocationPage {
                virt: virt_addr,
                old_phys,
                old_entry,
                new_phys,
            });
        }
        Ok(pages)
    }

    fn rollback_relocation(&self, pages: &[RelocationPage], installed: usize) {
        for page in pages[..installed].iter().rev() {
            self.replace_4k_no_flush(page.virt, page.old_entry)
                .unwrap_or_else(|error| {
                    panic!(
                        "RISC-V AddressSpace::relocate rollback failed at {:#x}: {error}",
                        page.virt
                    )
                });
        }
        if installed > 0 {
            let first = pages[0].virt;
            let last = pages[installed - 1].virt;
            self.flush_tlb_pages(first, (last - first) / PAGE_SIZE + 1);
        }
        for page in pages {
            self.machine.free_frame(page.new_phys);
        }
    }

    fn rollback_partial_commit(&self, start: usize, mapped_pages: usize) {
        let mut batch = [(0usize, 0u64); TLB_DECOMMIT_BATCH_PAGES];
        let mut batch_count = 0;
        for page in 0..mapped_pages {
            let virt = start + page * PAGE_SIZE;
            let entry = match self.unmap_4k_no_flush(virt) {
                Ok(UnmapLeaf::Present(entry)) => entry,
                Ok(UnmapLeaf::DemandZero) => continue,
                Err(error) => {
                    panic!("RISC-V AddressSpace::commit rollback failed at {virt:#x}: {error}")
                }
            };
            batch[batch_count] = (virt, entry);
            batch_count += 1;
            if batch_count == TLB_DECOMMIT_BATCH_PAGES {
                self.flush_and_dealloc_sparse(&batch[..batch_count]);
                batch_count = 0;
            }
        }
        if batch_count != 0 {
            self.flush_and_dealloc_sparse(&batch[..batch_count]);
        }
    }

    fn rollback_partial_protect(&self, start: usize, old_entries: &[ProtectLeaf]) {
        let mut first_present: Option<usize> = None;
        let mut last_present = 0usize;
        for (page, leaf_kind) in old_entries.iter().copied().enumerate().rev() {
            let virt = start + page * PAGE_SIZE;
            match leaf_kind {
                ProtectLeaf::Swapped => continue,
                ProtectLeaf::DemandZero(old_dz) => {
                    let Some(entry_ptr) = self.leaf_entry(virt) else {
                        continue;
                    };
                    // SAFETY: `leaf_entry` walked live tables under `state`.
                    let leaf = unsafe { &*entry_ptr };
                    let mut raw = leaf.load(Ordering::Acquire);
                    loop {
                        if is_demand_zero_entry(raw) {
                            match leaf.compare_exchange_weak(
                                raw,
                                old_dz,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            ) {
                                Ok(_) => break,
                                Err(observed) => {
                                    raw = observed;
                                    continue;
                                }
                            }
                        }
                        if raw & PTE_VALID != 0 {
                            let ppn_bits = raw & PTE_PPN_MASK;
                            let restored = ppn_bits
                                | (old_dz & PTE_LEAF_MASK)
                                | PTE_VALID
                                | PTE_ACCESSED
                                | PTE_DIRTY;
                            match leaf.compare_exchange_weak(
                                raw,
                                restored,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            ) {
                                Ok(_) => {
                                    first_present =
                                        Some(first_present.map_or(virt, |f| f.min(virt)));
                                    last_present = last_present.max(virt);
                                    break;
                                }
                                Err(observed) => raw = observed,
                            }
                        } else {
                            break;
                        }
                    }
                }
                ProtectLeaf::Present(entry) => {
                    self.replace_4k_no_flush(virt, entry)
                        .unwrap_or_else(|error| {
                            panic!(
                                "RISC-V AddressSpace::protect rollback failed at {virt:#x}: {error}"
                            )
                        });
                    first_present = Some(first_present.map_or(virt, |f| f.min(virt)));
                    last_present = last_present.max(virt);
                }
            }
        }
        if let Some(first) = first_present {
            self.flush_tlb_pages(first, (last_present - first) / PAGE_SIZE + 1);
        }
    }

    fn decommit_mapped_range(&self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        let mut batch = [(0usize, 0u64); TLB_DECOMMIT_BATCH_PAGES];
        let mut batch_count = 0;
        for offset in (0..virt.byte_len).step_by(PAGE_SIZE) {
            let page = virt.start.raw() + offset;
            match self.unmap_4k_no_flush(page) {
                Ok(UnmapLeaf::DemandZero) => continue,
                Ok(UnmapLeaf::Present(entry)) => {
                    batch[batch_count] = (page, entry);
                    batch_count += 1;
                    if batch_count == TLB_DECOMMIT_BATCH_PAGES {
                        self.flush_and_dealloc_sparse(&batch[..batch_count]);
                        batch_count = 0;
                    }
                }
                Err(error) => {
                    if batch_count != 0 {
                        self.flush_and_dealloc_sparse(&batch[..batch_count]);
                    }
                    return Err(error);
                }
            }
        }
        if batch_count != 0 {
            self.flush_and_dealloc_sparse(&batch[..batch_count]);
        }
        Ok(())
    }

    fn flush_and_dealloc_sparse(&self, batch: &[(usize, u64)]) {
        if batch.is_empty() {
            return;
        }
        for &(page, _) in batch {
            self.machine.fence_local_page(page);
        }
        let first = batch[0].0;
        let last = batch[batch.len() - 1].0;
        self.machine
            .remote_sfence_vma(first, last - first + PAGE_SIZE);
        for &(_, entry) in batch {
            if entry & PTE_COW == 0 {
                self.machine.free_frame(entry_phys(entry));
            }
        }
    }

    /// Decommits only the committed subranges of `range`.
    pub fn decommit_committed_subranges(&self, range: VirtRange) -> Result<(), AddressSpaceError> {
        validate_range(range)?;
        let mut state = self.state.lock();
        self.swap
            .discard(self, state.reservations.take_swap_entries_in(range));
        let removal = state.reservations.take_committed_intersections(range)?;
        self.drop_substituted_parts(&removal.substituted);
        for subrange in removal.ranges {
            self.decommit_mapped_outside(subrange, &removal.substituted)?;
        }
        let retired = state.cow_images.release_mapped_pages(&removal.cow_pages);
        drop(state);
        self.free_cow_batches(retired);
        Ok(())
    }

    fn present_leaf_ptrs(
        &self,
        virt: VirtRange,
    ) -> Result<Vec<*const AtomicU64>, AddressSpaceError> {
        let mut leaves = Vec::with_capacity(virt.byte_len / PAGE_SIZE);
        for offset in (0..virt.byte_len).step_by(PAGE_SIZE) {
            let leaf = self
                .leaf_entry(virt.start.raw() + offset)
                .ok_or(AddressSpaceError::NotCommitted)?;
            // SAFETY: the pointer came from a walk of live tables and `state`
            // is held.
            if unsafe { &*leaf }.load(Ordering::Acquire) & PTE_VALID == 0 {
                return Err(AddressSpaceError::NotCommitted);
            }
            leaves.push(leaf);
        }
        Ok(leaves)
    }

    fn substitutable_leaf_ptrs(
        &self,
        virt: VirtRange,
    ) -> Result<Vec<*const AtomicU64>, AddressSpaceError> {
        let mut leaves = Vec::with_capacity(virt.byte_len / PAGE_SIZE);
        for offset in (0..virt.byte_len).step_by(PAGE_SIZE) {
            let leaf = self
                .leaf_entry(virt.start.raw() + offset)
                .ok_or(AddressSpaceError::NotCommitted)?;
            // SAFETY: the pointer came from a walk of live tables and `state`
            // is held.
            let entry = unsafe { &*leaf }.load(Ordering::Acquire);
            if entry & PTE_VALID == 0
                && swap_entry_token(entry).is_none()
                && !is_demand_zero_entry(entry)
            {
                return Err(AddressSpaceError::NotCommitted);
            }
            leaves.push(leaf);
        }
        Ok(leaves)
    }

    fn drop_substituted_leaves(&self, virt: VirtRange) {
        let mut dropped = false;
        for offset in (0..virt.byte_len).step_by(PAGE_SIZE) {
            dropped |= matches!(
                self.unmap_4k_no_flush(virt.start.raw() + offset),
                Ok(UnmapLeaf::Present(_))
            );
        }
        if dropped {
            self.flush_tlb_pages(virt.start.raw(), virt.byte_len / PAGE_SIZE);
        }
    }

    fn drop_substituted_parts(&self, parts: &[VirtRange]) {
        for part in parts {
            self.drop_substituted_leaves(*part);
        }
    }

    fn decommit_mapped_outside(
        &self,
        range: VirtRange,
        substituted: &[VirtRange],
    ) -> Result<(), AddressSpaceError> {
        for part in ranges_outside(range, substituted) {
            self.decommit_mapped_range(part)?;
        }
        Ok(())
    }

    fn substitute_leaves(
        &self,
        virt: VirtRange,
        physical: usize,
        pte_flags: u64,
    ) -> Result<(), AddressSpaceError> {
        let last_phys = physical
            .checked_add(virt.byte_len.saturating_sub(PAGE_SIZE))
            .ok_or(AddressSpaceError::Misaligned)?;
        if !phys_fits_sv48(physical) || !phys_fits_sv48(last_phys) {
            return Err(AddressSpaceError::Misaligned);
        }
        let mut state = self.state.lock();
        state.reservations.check_substitutable(virt)?;
        let leaves = self.substitutable_leaf_ptrs(virt)?;
        let mut replaced = Vec::with_capacity(leaves.len());
        let mut had_valid = false;
        for (index, leaf) in leaves.into_iter().enumerate() {
            let ppn = ((physical + index * PAGE_SIZE) as u64) >> PAGE_SHIFT;
            let new_entry =
                (ppn << PTE_PPN_SHIFT) | pte_flags | PTE_VALID | PTE_ACCESSED | PTE_DIRTY;
            // SAFETY: `leaf` came from `substitutable_leaf_ptrs` and `state` is
            // held. Atomic swap prevents a racing demand-zero fault from
            // slipping a frame into the slot.
            let old_entry = unsafe { &*leaf }.swap(new_entry, Ordering::AcqRel);
            if old_entry & PTE_VALID != 0 {
                had_valid = true;
                if old_entry & PTE_COW == 0 {
                    replaced.push(old_entry);
                }
            }
        }
        if had_valid {
            self.flush_tlb_pages(virt.start.raw(), virt.byte_len / PAGE_SIZE);
        } else {
            for offset in (0..virt.byte_len).step_by(PAGE_SIZE) {
                self.machine.fence_local_page(virt.start.raw() + offset);
            }
        }
        for entry in replaced {
            self.machine.free_frame(entry_phys(entry));
        }
        let substituted = state.reservations.record_substitute(virt)?;
        self.swap.discard(self, substituted.swapped);
        let retired = state
            .cow_images
            .release_mapped_pages(&substituted.cow_pages);
        drop(state);
        self.free_cow_batches(retired);
        Ok(())
    }

    /// Commits uncommitted subranges and re-protects already-committed
    /// subranges of `range` to `flags`.
    pub fn ensure_accessible_subranges(
        &self,
        range: VirtRange,
        flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        validate_range(range)?;
        let mut state = self.state.lock();
        let plan = state.reservations.accessibility_plan(range)?;
        for subrange in plan.protect {
            self.protect_locked(&mut state.reservations, subrange, flags)?;
        }
        for subrange in plan.commit {
            self.commit_locked(&mut state.reservations, subrange, flags)?;
        }
        Ok(())
    }

    /// Populates uncommitted subranges with demand-zero leaves and re-protects
    /// already-committed subranges of `range` to `flags`.
    pub fn ensure_demand_zero_subranges(
        &self,
        range: VirtRange,
        flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        validate_range(range)?;
        let mut state = self.state.lock();
        let plan = state.reservations.accessibility_plan(range)?;
        for subrange in plan.protect {
            self.protect_locked(&mut state.reservations, subrange, flags)?;
        }
        for subrange in plan.commit {
            self.commit_demand_zero_locked(&mut state.reservations, subrange, flags)?;
        }
        Ok(())
    }

    fn commit_demand_zero_locked(
        &self,
        state: &mut ReservationTracker,
        virt: VirtRange,
        flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        let pte_flags = page_flags_to_pte(flags)?;
        state.precheck_commit(virt)?;
        self.swap.discard(self, state.take_swap_entries_in(virt));
        self.map_demand_zero_pages(virt, pte_flags)?;
        let owner = self.machine.current_owner();
        self.swap
            .discard(self, state.record_demand_zero_commit(virt, flags, owner)?);
        Ok(())
    }

    fn commit_locked(
        &self,
        state: &mut ReservationTracker,
        virt: VirtRange,
        flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        let pte_flags = page_flags_to_pte(flags)?;
        state.precheck_commit(virt)?;
        self.swap.discard(self, state.take_swap_entries_in(virt));

        let mut mapped_pages = 0;
        for offset in (0..virt.byte_len).step_by(PAGE_SIZE) {
            let virt_addr = virt.start.raw() + offset;
            let phys = match self.machine.allocate_frame() {
                Ok(phys) => phys,
                Err(error) => {
                    self.rollback_partial_commit(virt.start.raw(), mapped_pages);
                    return Err(error);
                }
            };
            if let Err(error) = self.map_4k_no_flush(virt_addr, phys, pte_flags) {
                self.machine.free_frame(phys);
                self.rollback_partial_commit(virt.start.raw(), mapped_pages);
                return Err(error);
            }
            mapped_pages += 1;
        }
        self.flush_tlb_pages(virt.start.raw(), mapped_pages);

        let owner = self.machine.current_owner();
        self.swap
            .discard(self, state.record_commit(virt, flags, owner)?);
        Ok(())
    }

    fn protect_locked(
        &self,
        state: &mut ReservationTracker,
        virt: VirtRange,
        flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        let pte_flags = page_flags_to_pte(flags)?;
        state.ensure_committed(virt)?;
        let mut first_present: Option<usize> = None;
        let mut last_present = 0usize;
        let mut old_entries: Vec<ProtectLeaf> = Vec::new();
        for offset in (0..virt.byte_len).step_by(PAGE_SIZE) {
            let page = virt.start.raw() + offset;
            match self.protect_4k_no_flush(page, pte_flags) {
                Ok(entry) => {
                    if matches!(entry, ProtectLeaf::Present(_)) {
                        if first_present.is_none() {
                            first_present = Some(page);
                        }
                        last_present = page;
                    }
                    old_entries.push(entry);
                }
                Err(error) => {
                    self.rollback_partial_protect(virt.start.raw(), &old_entries);
                    return Err(error);
                }
            }
        }
        if let Some(first) = first_present {
            self.flush_tlb_pages(first, (last_present - first) / PAGE_SIZE + 1);
        }
        state.record_protect(virt, flags)?;
        Ok(())
    }
}

impl<M: Machine> SwapLeafFormat for RiscvUserAddressSpace<M> {
    fn swapped_token(&self, addr: VirtAddr) -> Option<SwapToken> {
        let virt = addr.page_floor().raw();
        if !(USER_VA_BASE..USER_VA_END).contains(&virt) {
            return None;
        }
        let entry_ptr = self.leaf_entry(virt)?;
        // SAFETY: `leaf_entry` walked live tables to an aligned `AtomicU64`.
        let entry = unsafe { &*entry_ptr }.load(Ordering::Acquire);
        swap_entry_token(entry)
    }

    fn detach(
        &self,
        _tracker: &ReservationTracker,
        addr: VirtAddr,
        token: SwapToken,
    ) -> Result<NonNull<u8>, AddressSpaceError> {
        let entry_ptr = self
            .leaf_entry(addr.raw())
            .ok_or(AddressSpaceError::NotCommitted)?;
        // SAFETY: `leaf_entry` walked live tables, and caller holds `state`.
        let leaf = unsafe { &*entry_ptr };
        let old_entry = leaf.load(Ordering::Acquire);
        if old_entry & PTE_VALID == 0 {
            return Err(AddressSpaceError::NotCommitted);
        }
        if old_entry & PTE_COW != 0 {
            return Err(AddressSpaceError::Substituted);
        }
        leaf.store(swap_entry(token), Ordering::Release);
        let ptr = self.machine.frame_pointer(entry_phys(old_entry));
        Ok(NonNull::new(ptr)
            .unwrap_or_else(|| panic!("RISC-V swap-out found a null pointer for a frame")))
    }

    fn detached(&self, start: VirtAddr, pages: usize) {
        self.flush_tlb_pages(start.raw(), pages);
    }

    fn attach(
        &self,
        _tracker: &ReservationTracker,
        addr: VirtAddr,
        expected: SwapToken,
        frame: NonNull<u8>,
        flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        let pte_flags = page_flags_to_pte(flags)?;
        let entry_ptr = self
            .leaf_entry(addr.raw())
            .ok_or(AddressSpaceError::NotSwapped)?;
        // SAFETY: `leaf_entry` walked live tables and caller holds `state`.
        let leaf = unsafe { &*entry_ptr };
        let current = leaf.load(Ordering::Acquire);
        if swap_entry_token(current) != Some(expected) {
            return Err(AddressSpaceError::NotSwapped);
        }
        let phys = self
            .machine
            .physical_address(frame)
            .ok_or(AddressSpaceError::Misaligned)?;
        if !phys_fits_sv48(phys) {
            return Err(AddressSpaceError::Misaligned);
        }
        let ppn = (phys as u64) >> PAGE_SHIFT;
        if flags.contains(PageFlags::EXECUTE) {
            self.machine.fence_instruction_streams();
        }
        leaf.store(
            (ppn << PTE_PPN_SHIFT) | pte_flags | PTE_VALID | PTE_ACCESSED | PTE_DIRTY,
            Ordering::Release,
        );
        self.machine.fence_local_page(addr.raw());
        Ok(())
    }

    fn clear_swapped(&self, addr: VirtAddr) {
        let Some(entry_ptr) = self.leaf_entry(addr.raw()) else {
            return;
        };
        // SAFETY: as in `attach`.
        let leaf = unsafe { &*entry_ptr };
        let entry = leaf.load(Ordering::Acquire);
        if swap_entry_token(entry).is_none() {
            return;
        }
        leaf.store(0, Ordering::Release);
    }

    fn test_and_clear_accessed(&self, addr: VirtAddr) -> Option<PageAge> {
        let entry_ptr = self.leaf_entry(addr.raw())?;
        // SAFETY: as in `attach`.
        let leaf = unsafe { &*entry_ptr };
        let entry = leaf.load(Ordering::Acquire);
        if entry & PTE_VALID == 0 || entry & PTE_COW != 0 {
            return None;
        }
        let previous = leaf.fetch_and(!PTE_ACCESSED, Ordering::AcqRel);
        Some(if previous & PTE_ACCESSED != 0 {
            PageAge::Hot
        } else {
            PageAge::Cold
        })
    }

    fn accessed_cleared(&self, _start: VirtAddr, _pages: usize) {
        self.machine.fence_local_all();
    }
}

impl<M: Machine> AddressSpace for RiscvUserAddressSpace<M> {
    fn reserve(&self, byte_len: usize) -> Result<VirtRange, AddressSpaceError> {
        if byte_len == 0 {
            return Err(AddressSpaceError::EmptyRange);
        }
        if !byte_len.is_multiple_of(PAGE_SIZE) {
            return Err(AddressSpaceError::Misaligned);
        }
        let range = self
            .carve_reservation(byte_len)
            .ok_or(AddressSpaceError::OutOfFrames)?;
        self.state.lock().reservations.reserve(range);
        Ok(range)
    }

    fn release(&self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        let mut state = self.state.lock();
        let released = state.reservations.release(virt)?;
        let cow_pages = released.cow_pages();
        self.swap.discard(self, released.swapped);
        for region in &released.committed {
            if region.substituted {
                self.drop_substituted_leaves(region.range);
            } else {
                // Use `unmap_demand_pages` so reservations holding prepared
                // demand-commit regions with untouched leaves release cleanly
                // without stranding the reservation or leaking frames.
                self.unmap_demand_pages(region.range);
            }
        }
        state.reservations.push_free_range(virt);
        let retired = state.cow_images.release_mapped_pages(&cow_pages);
        drop(state);
        self.free_cow_batches(retired);
        Ok(())
    }

    fn commit(&self, virt: VirtRange, flags: PageFlags) -> Result<(), AddressSpaceError> {
        validate_range(virt)?;
        let mut state = self.state.lock();
        self.commit_locked(&mut state.reservations, virt, flags)
    }

    fn decommit(&self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        validate_range(virt)?;
        let mut state = self.state.lock();
        let removed = state.reservations.record_decommit(virt)?;
        let mut frameless = removed.substituted.clone();
        frameless.extend(
            removed
                .swapped
                .iter()
                .map(|entry| VirtRange::new(entry.addr, PAGE_SIZE)),
        );
        frameless.sort_by_key(|part| part.start.raw());
        self.swap.discard(self, removed.swapped);
        self.drop_substituted_parts(&removed.substituted);
        self.decommit_mapped_outside(virt, &frameless)?;
        let retired = state.cow_images.release_mapped_pages(&removed.cow_pages);
        drop(state);
        self.free_cow_batches(retired);
        Ok(())
    }

    fn allocate_run(
        &self,
        bytes: usize,
        placement: DmaPlacement,
    ) -> Result<PhysicalRange, AddressSpaceError> {
        if bytes == 0 {
            return Err(AddressSpaceError::EmptyRange);
        }
        if !bytes.is_multiple_of(PAGE_SIZE) {
            return Err(AddressSpaceError::Misaligned);
        }
        let align = usize::try_from(placement.align)
            .ok()
            .filter(|align| align.is_power_of_two() && *align >= PAGE_SIZE)
            .ok_or(AddressSpaceError::Misaligned)?;
        let layout =
            Layout::from_size_align(bytes, align).map_err(|_| AddressSpaceError::Misaligned)?;
        let phys = self.machine.allocate_run(layout)?;
        if !placement.accepts(phys as u64, bytes as u64) {
            self.free_pinned_run(phys, bytes, align);
            return Err(AddressSpaceError::OutOfFrames);
        }
        Ok(PhysicalRange::new(phys as u64, bytes as u64))
    }

    fn free_run(&self, run: PhysicalRange, align: u64) -> Result<(), AddressSpaceError> {
        let align = usize::try_from(align)
            .ok()
            .filter(|align| align.is_power_of_two() && *align >= PAGE_SIZE)
            .ok_or(AddressSpaceError::Misaligned)?;
        let bytes = usize::try_from(run.bytes).map_err(|_| AddressSpaceError::Misaligned)?;
        let start = usize::try_from(run.start).map_err(|_| AddressSpaceError::Misaligned)?;
        if bytes == 0 || !bytes.is_multiple_of(PAGE_SIZE) || !start.is_multiple_of(align) {
            return Err(AddressSpaceError::Misaligned);
        }
        self.free_pinned_run(start, bytes, align);
        Ok(())
    }

    fn substitute_memory(
        &self,
        virt: VirtRange,
        physical: PhysicalRange,
        flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        validate_range(virt)?;
        if physical.bytes as usize != virt.byte_len
            || !(physical.start as usize).is_multiple_of(PAGE_SIZE)
        {
            return Err(AddressSpaceError::Misaligned);
        }
        let pte_flags = page_flags_to_pte(flags)?;
        self.substitute_leaves(virt, physical.start as usize, pte_flags)
    }

    fn substitute_device(
        &self,
        virt: VirtRange,
        region: DeviceRegion,
    ) -> Result<(), AddressSpaceError> {
        validate_range(virt)?;
        if !region.is_frame_aligned() || region.physical.bytes as usize != virt.byte_len {
            return Err(AddressSpaceError::Misaligned);
        }
        let pte_flags = Self::device_pte(region.attributes);
        self.substitute_leaves(virt, region.physical.start as usize, pte_flags)
    }

    fn restore(&self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        validate_range(virt)?;
        let mut state = self.state.lock();
        let regions = state.reservations.substituted_regions(virt)?;
        let mut page_flags = Vec::with_capacity(virt.byte_len / PAGE_SIZE);
        for region in &regions {
            let pte_flags = page_flags_to_pte(region.flags)?;
            page_flags.extend(core::iter::repeat_n(
                pte_flags,
                region.range.byte_len / PAGE_SIZE,
            ));
        }
        let leaves = self.present_leaf_ptrs(virt)?;
        let mut fresh = Vec::with_capacity(leaves.len());
        for _ in &leaves {
            match self.machine.allocate_frame() {
                Ok(phys) if phys_fits_sv48(phys) => fresh.push(phys),
                Ok(phys) => {
                    self.machine.free_frame(phys);
                    for allocated in fresh {
                        self.machine.free_frame(allocated);
                    }
                    return Err(AddressSpaceError::Misaligned);
                }
                Err(error) => {
                    for allocated in fresh {
                        self.machine.free_frame(allocated);
                    }
                    return Err(error);
                }
            }
        }
        for ((leaf, phys), pte_flags) in leaves.into_iter().zip(fresh).zip(page_flags) {
            let ppn = (phys as u64) >> PAGE_SHIFT;
            // SAFETY: `leaf` came from `present_leaf_ptrs` and `state` is held.
            unsafe { &*leaf }.store(
                (ppn << PTE_PPN_SHIFT) | pte_flags | PTE_VALID | PTE_ACCESSED | PTE_DIRTY,
                Ordering::Release,
            );
        }
        self.flush_tlb_pages(virt.start.raw(), virt.byte_len / PAGE_SIZE);
        state.reservations.record_restore(virt)
    }

    fn withdraw(&self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        validate_range(virt)?;
        let mut state = self.state.lock();
        state.reservations.substituted_regions(virt)?;
        self.drop_substituted_leaves(virt);
        state.reservations.record_withdraw(virt)
    }

    fn protect(&self, virt: VirtRange, flags: PageFlags) -> Result<(), AddressSpaceError> {
        validate_range(virt)?;
        let mut state = self.state.lock();
        self.protect_locked(&mut state.reservations, virt, flags)
    }

    fn prepare_demand_commit(
        &self,
        virt: VirtRange,
        flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        validate_range(virt)?;
        let _ = page_flags_to_pte(flags)?;
        let mut state = self.state.lock();
        state.reservations.precheck_commit(virt)?;
        for block in virt.block_starts(LEAF_TABLE_SPAN) {
            self.ensure_leaf_table(block.raw())?;
        }
        self.swap.discard(
            self,
            state
                .reservations
                .record_commit(virt, flags, MemoryOwner::NONE)?,
        );
        Ok(())
    }

    fn commit_demand_page(
        &self,
        addr: VirtAddr,
        frame: NonNull<u8>,
        flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        if !addr.is_page_aligned() {
            return Err(AddressSpaceError::Misaligned);
        }
        let pte_flags = page_flags_to_pte(flags)?;
        let virt = addr.raw();
        if !(USER_VA_BASE..USER_VA_END).contains(&virt) {
            return Err(AddressSpaceError::NotDemandCommit);
        }
        let entry_ptr = self
            .leaf_entry(virt)
            .ok_or(AddressSpaceError::NotDemandCommit)?;
        let phys = self
            .machine
            .physical_address(frame)
            .ok_or(AddressSpaceError::Misaligned)?;
        if !phys_fits_sv48(phys) {
            return Err(AddressSpaceError::Misaligned);
        }
        // SAFETY: the walk above ran through live tables, and the leaf belongs
        // to a prepared demand-commit region that only its fiber faults on.
        let leaf = unsafe { &*entry_ptr };
        let ppn = (phys as u64) >> PAGE_SHIFT;
        let new_entry = (ppn << PTE_PPN_SHIFT) | pte_flags | PTE_VALID | PTE_ACCESSED | PTE_DIRTY;
        if leaf
            .compare_exchange(0, new_entry, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(AddressSpaceError::Overlap);
        }
        self.machine.fence_local_page(virt);
        Ok(())
    }

    fn end_demand_commit(
        &self,
        virt: VirtRange,
        mapped: VirtRange,
    ) -> Result<(), AddressSpaceError> {
        validate_range(virt)?;
        if !virt.encloses(mapped) {
            return Err(AddressSpaceError::NotDemandCommit);
        }
        let mut state = self.state.lock();
        let removed = state.reservations.record_decommit(virt)?;
        debug_assert!(
            removed.swapped.is_empty()
                && removed.substituted.is_empty()
                && removed.cow_pages.is_empty(),
            "a demand-commit region is never offered to the swap policy, substituted, or cow-mapped"
        );
        self.swap.discard(self, removed.swapped);
        self.unmap_demand_pages(mapped);
        Ok(())
    }

    fn translate(&self, addr: VirtAddr) -> Translation {
        if addr.raw() < USER_VA_BASE || addr.raw() >= USER_VA_END {
            return Translation::Unmapped;
        }
        let state = self.state.lock();
        let committed = match state.reservations.lookup(addr) {
            ReservationLookup::Unreserved => return Translation::Unmapped,
            ReservationLookup::Reserved => return Translation::Reserved,
            ReservationLookup::Committed(region) => region,
        };
        let virt = addr.raw() & !(PAGE_SIZE - 1);
        match self.translate_4k(virt) {
            Some((phys, _)) => Translation::Committed {
                frame: PhysFrame::from_phys_addr(phys),
                flags: committed.flags,
            },
            None => Translation::Reserved,
        }
    }

    fn relocate(&self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        validate_range(virt)?;
        let state = self.state.lock();
        state.reservations.ensure_committed(virt)?;
        state.reservations.ensure_unsubstituted(virt)?;

        let pages = self.build_relocation_plan(virt)?;
        for (index, page) in pages.iter().enumerate() {
            let new_entry = (((page.new_phys as u64) >> PAGE_SHIFT) << PTE_PPN_SHIFT)
                | (page.old_entry & PTE_FLAGS_MASK);
            if let Err(error) = self.replace_4k_no_flush(page.virt, new_entry) {
                self.rollback_relocation(&pages, index);
                return Err(error);
            }
        }
        if !pages.is_empty() {
            self.flush_tlb_pages(virt.start.raw(), virt.byte_len / PAGE_SIZE);
        }
        for page in &pages {
            self.machine.free_frame(page.old_phys);
        }
        Ok(())
    }

    fn detach_pages(
        &self,
        requests: &[(VirtAddr, SwapToken)],
        out: &mut Vec<Result<DetachedPage, AddressSpaceError>>,
    ) {
        self.swap
            .detach_pages(&mut self.state.lock().reservations, self, requests, out);
    }

    fn put_back_page(&self, page: DetachedPage) -> Result<(), PutBackError> {
        self.swap
            .put_back_page(&mut self.state.lock().reservations, self, page)
    }

    fn free_detached_page(&self, page: DetachedPage) {
        self.swap.free_detached_page(page);
    }

    fn swap_in_page<Fill>(
        &self,
        addr: VirtAddr,
        expected: SwapToken,
        fill: Fill,
    ) -> Result<(), AddressSpaceError>
    where
        Fill: FnOnce(&mut [u8]),
    {
        struct ReservationsGuard<'a>(spin::MutexGuard<'a, AddressSpaceState>);

        impl core::ops::Deref for ReservationsGuard<'_> {
            type Target = ReservationTracker;

            fn deref(&self) -> &Self::Target {
                &self.0.reservations
            }
        }

        impl core::ops::DerefMut for ReservationsGuard<'_> {
            fn deref_mut(&mut self) -> &mut Self::Target {
                &mut self.0.reservations
            }
        }

        self.swap.swap_in_page(
            self,
            || ReservationsGuard(self.state.lock()),
            addr,
            expected,
            fill,
        )
    }

    fn swapped_token(&self, addr: VirtAddr) -> Option<SwapToken> {
        SwapLeafFormat::swapped_token(self, addr)
    }

    fn scan_committed_pages<Visit>(&self, owner: u64, visit: Visit) -> usize
    where
        Visit: FnMut(VirtAddr, PageFlags, PageAge) -> bool,
    {
        self.swap
            .scan_committed_pages(&self.state.lock().reservations, self, owner, visit)
    }

    fn owned_resident_bytes(&self, owner: u64) -> u64 {
        self.state
            .lock()
            .reservations
            .owned_resident_bytes_with(MemoryOwner::new(owner), |range| {
                self.count_present_private_bytes(range)
            })
    }

    fn visit_owned_resident_bytes<Visit>(&self, mut visit: Visit)
    where
        Visit: FnMut(u64, u64),
    {
        self.state
            .lock()
            .reservations
            .visit_owned_resident_bytes_with(
                |range| self.count_present_private_bytes(range),
                |owner, bytes| visit(owner.raw(), bytes),
            );
    }

    fn drain_orphaned_swap_tokens<Visit>(&self, visit: Visit) -> usize
    where
        Visit: FnMut(SwapToken),
    {
        self.swap.drain_orphaned_swap_tokens(visit)
    }

    fn create_cow_image(&self, data: &[u8]) -> Result<CowImageId, AddressSpaceError> {
        if data.is_empty() {
            return Err(AddressSpaceError::EmptyRange);
        }
        if !data.len().is_multiple_of(PAGE_SIZE) {
            return Err(AddressSpaceError::Misaligned);
        }
        let page_count = data.len() / PAGE_SIZE;
        let mut frames: Vec<PhysFrame> = Vec::with_capacity(page_count);
        for chunk in data.as_chunks::<PAGE_SIZE>().0 {
            let phys = match self.machine.allocate_frame_uninit() {
                Ok(phys) => phys,
                Err(error) => {
                    for frame in frames {
                        self.machine.free_frame(frame.phys_addr());
                    }
                    return Err(error);
                }
            };
            if !phys_fits_sv48(phys) {
                self.machine.free_frame(phys);
                for frame in frames {
                    self.machine.free_frame(frame.phys_addr());
                }
                return Err(AddressSpaceError::Misaligned);
            }
            let dst = self.machine.frame_pointer(phys);
            // SAFETY: `dst` is a freshly allocated exclusive `PAGE_SIZE` frame
            // disjoint from `chunk`.
            unsafe {
                ptr::copy_nonoverlapping(chunk.as_ptr(), dst, PAGE_SIZE);
            }
            frames.push(PhysFrame::from_phys_addr(phys));
        }
        Ok(self
            .state
            .lock()
            .cow_images
            .insert(frames.into_boxed_slice()))
    }

    fn release_cow_image(&self, image: CowImageId) -> Result<(), AddressSpaceError> {
        let frames = self.state.lock().cow_images.release_handle(image)?;
        if let Some(frames) = frames {
            for frame in frames.iter() {
                self.machine.free_frame(frame.phys_addr());
            }
        }
        Ok(())
    }

    fn map_cow_image(
        &self,
        virt: VirtRange,
        image: CowImageId,
        flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        validate_range(virt)?;
        if !flags.contains(PageFlags::READ) {
            return Err(AddressSpaceError::InvalidFlags);
        }
        let pte_flags = page_flags_to_pte(flags)?;
        let cow_pte_flags = (pte_flags & !PTE_WRITE) | PTE_COW;

        let mut state = self.state.lock();
        let page_count = {
            let frames = state.cow_images.frames_if_live(image)?;
            if frames.len() * PAGE_SIZE != virt.byte_len {
                return Err(AddressSpaceError::CowImageLengthMismatch);
            }
            frames.len()
        };
        state.reservations.precheck_cow_map(virt)?;

        let mut leaves = Vec::with_capacity(page_count);
        for offset in (0..virt.byte_len).step_by(PAGE_SIZE) {
            leaves.push(self.ensure_leaf_entry(virt.start.raw() + offset)?);
        }

        let frames = state
            .cow_images
            .frames_if_live(image)
            .expect("image stayed live under the reservation lock");
        let mut old_private = Vec::new();
        let mut had_valid = false;
        for (leaf, frame) in leaves.into_iter().zip(frames.iter().copied()) {
            let ppn = (frame.phys_addr() as u64) >> PAGE_SHIFT;
            let new_entry =
                (ppn << PTE_PPN_SHIFT) | cow_pte_flags | PTE_VALID | PTE_ACCESSED | PTE_DIRTY;
            // SAFETY: `ensure_leaf_entry` returned a live `AtomicU64` leaf PTE
            // and `state` is held. Atomic swap prevents a racing demand-zero
            // fault from slipping a frame into a slot being replaced by CoW.
            let old = unsafe { &*leaf }.swap(new_entry, Ordering::AcqRel);
            if old & PTE_VALID != 0 {
                had_valid = true;
                if old & PTE_COW == 0 {
                    old_private.push(entry_phys(old));
                }
            }
        }
        if had_valid {
            self.flush_tlb_pages(virt.start.raw(), page_count);
        } else {
            for offset in (0..virt.byte_len).step_by(PAGE_SIZE) {
                self.machine.fence_local_page(virt.start.raw() + offset);
            }
        }

        state.cow_images.add_mapped_pages(image, page_count);
        let owner = self.machine.current_owner();
        let replaced = state
            .reservations
            .record_cow_map(virt, flags, owner, image)?;
        self.swap.discard(self, replaced.swapped);
        let retired = state
            .cow_images
            .release_mapped_pages(&replaced.displaced_cow_pages);
        drop(state);

        for phys in old_private {
            self.machine.free_frame(phys);
        }
        self.free_cow_batches(retired);
        Ok(())
    }

    fn resolve_cow_fault(&self, addr: VirtAddr) -> Result<bool, AddressSpaceError> {
        let page_va = addr.page_floor();
        if !(USER_VA_BASE..USER_VA_END).contains(&page_va.raw()) {
            return Ok(false);
        }
        let mut state = self.state.lock();
        let region = match state.reservations.lookup(page_va) {
            ReservationLookup::Committed(region)
                if !region.substituted && region.flags.contains(PageFlags::WRITE) =>
            {
                region
            }
            _ => return Ok(false),
        };
        let Some(leaf) = self.leaf_entry(page_va.raw()) else {
            return Ok(false);
        };
        // SAFETY: `leaf_entry` walked live tables and `state` is held.
        let pte = unsafe { &*leaf };
        let old = pte.load(Ordering::Acquire);
        if old & PTE_VALID == 0 {
            return Ok(false);
        }
        if old & PTE_COW == 0 {
            if old & PTE_WRITE != 0 {
                self.flush_tlb_pages(page_va.raw(), 1);
                return Ok(true);
            }
            return Ok(false);
        }
        if region.cow_image.is_none() {
            return Ok(false);
        }

        // Validate permissions before allocating the private frame so an error
        // cannot leak `dst_phys`.
        let pte_flags = page_flags_to_pte(region.flags)?;
        let src_phys = entry_phys(old);
        let dst_phys = self.machine.allocate_frame_beside(src_phys)?;
        if !phys_fits_sv48(dst_phys) {
            self.machine.free_frame(dst_phys);
            return Err(AddressSpaceError::Misaligned);
        }
        let src = self.machine.frame_pointer(src_phys).cast_const();
        let dst = self.machine.frame_pointer(dst_phys);
        // SAFETY: `src_phys` is a live shared image frame kept alive under
        // `state` and `dst_phys` is a freshly allocated exclusive frame.
        unsafe {
            ptr::copy_nonoverlapping(src, dst, PAGE_SIZE);
        }
        let ppn = (dst_phys as u64) >> PAGE_SHIFT;
        if region.flags.contains(PageFlags::EXECUTE) {
            self.machine.fence_instruction_streams();
        }
        pte.store(
            (ppn << PTE_PPN_SHIFT) | pte_flags | PTE_VALID | PTE_ACCESSED | PTE_DIRTY,
            Ordering::Release,
        );
        self.flush_tlb_pages(page_va.raw(), 1);

        let image = state.reservations.record_cow_break(page_va)?;
        let retired = state.cow_images.release_mapped_pages(&[(image, 1)]);
        drop(state);
        self.free_cow_batches(retired);
        Ok(true)
    }
}

impl<M: InstalledMachine> InstalledAddressSpace for RiscvUserAddressSpace<M> {
    fn installed() -> &'static Self {
        M::installed()
    }

    fn decommit_committed_subranges(&self, range: VirtRange) -> Result<(), AddressSpaceError> {
        RiscvUserAddressSpace::decommit_committed_subranges(self, range)
    }

    fn ensure_accessible_subranges(
        &self,
        range: VirtRange,
        flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        RiscvUserAddressSpace::ensure_accessible_subranges(self, range, flags)
    }

    fn ensure_demand_zero_subranges(
        &self,
        range: VirtRange,
        flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        RiscvUserAddressSpace::ensure_demand_zero_subranges(self, range, flags)
    }
}

fn page_flags_to_pte(flags: PageFlags) -> Result<u64, AddressSpaceError> {
    // RISC-V has no allocation-tag storage to map.
    if flags.is_empty() || flags.contains(PageFlags::TAGGED) {
        return Err(AddressSpaceError::InvalidFlags);
    }
    let mut pte = 0u64;
    if flags.contains(PageFlags::READ) {
        pte |= PTE_READ;
    }
    // Write without read is a reserved Sv48 leaf encoding, so write implies
    // read (matching AArch64's AP_KERNEL_RW).
    if flags.contains(PageFlags::WRITE) {
        pte |= PTE_READ | PTE_WRITE;
    }
    if flags.contains(PageFlags::EXECUTE) {
        pte |= PTE_EXECUTE;
    }
    Ok(pte)
}
