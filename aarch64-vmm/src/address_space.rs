//! ARMv8-A Stage-1 user virtual address space over a [`Machine`]'s page tables.
//!
//! Reservations live in `[USER_VA_BASE..USER_VA_END)`, a clean 32 TiB window
//! inside `TTBR1_EL1` well clear of HHDM and the kernel image so address values
//! are unambiguous in fault traces.
//!
//! # Concurrency contract
//!
//! Every page-table mutation (leaf writes, intermediate-table allocation in
//! `ensure_table`, unmap, protect, relocation, substitution, CoW break) runs
//! while holding the `state` mutex, so two processors can never race an
//! invalid table slot and orphan each other's freshly mapped leaves. Lock-free
//! reads (`classify_write_fault`, `is_page_present`, `swapped_token`) and
//! lock-free fault resolvers (`set_access_flag`, `resolve_demand_zero_fault`,
//! `commit_demand_page`) walk tables via atomic [`AtomicU64`] descriptor loads
//! and updates: table frames are never freed while the address space lives,
//! intermediate table descriptors are published with `Release` stores, and
//! every descriptor access across the entire crate is atomic (no non-atomic
//! volatile accesses ever race atomic operations).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::alloc::Layout;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicU64, Ordering};

use helios_hal::boot::{BootMemoryKind, BootMemoryMap};
use helios_hal::device::{DeviceRegion, DeviceRegionAttributes, DmaPlacement, MemoryKind};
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

use crate::{ENTRIES_PER_TABLE, InstalledMachine, Machine, PageTable};

/// 4 KiB Stage-1 granule size.
pub const PAGE: usize = PhysFrame::SIZE;
/// Bytes one level-3 table maps: 512 four-kilobyte pages.
const LEAF_TABLE_SPAN: usize = PAGE * ENTRIES_PER_TABLE;
/// Maximum sparse pages buffered before issuing one batched TLB flush.
const TLB_DECOMMIT_BATCH_PAGES: usize = 128;

/// Bit shift of the 3-bit `AttrIndx[2:0]` field in an ARMv8-A Stage-1 block or
/// page descriptor.
pub const PAGE_ATTR_INDEX_SHIFT: u64 = 2;
/// MAIR index 0: Normal outer/inner write-back cacheable memory.
pub const PAGE_ATTR_NORMAL_INDEX: u64 = 0;
/// MAIR index 5: Normal tagged outer/inner write-back cacheable memory (MTE).
pub const PAGE_ATTR_NORMAL_TAGGED_INDEX: u64 = 5;
/// MAIR index 6: Normal non-cacheable memory (write-combining).
pub const PAGE_ATTR_NORMAL_NC_INDEX: u64 = 6;
/// MAIR index 7: Device-nGnRnE memory.
pub const PAGE_ATTR_DEVICE_INDEX: u64 = 7;

/// Descriptor valid bit (bit 0).
pub const VALID: u64 = 1 << 0;
/// Level-3 4 KiB page descriptor encoding (`0b11`).
pub const PAGE_DESCRIPTOR: u64 = 0b11;
/// Level-0..2 next-level table descriptor encoding (`0b11`).
pub const TABLE_DESCRIPTOR: u64 = 0b11;
/// Level-1/2 block descriptor encoding (`0b01`).
pub const BLOCK_DESCRIPTOR: u64 = 0b01;
/// Access Flag bit (bit 10).
pub const AF: u64 = 1 << 10;
/// Inner-shareable attribute (`SH = 0b11`, bits `[9:8]`).
pub const SH_INNER: u64 = 0b11 << 8;
/// The MAIR attribute index field of a leaf descriptor, `AttrIndx[2:0]`.
pub const ATTR_INDEX_MASK: u64 = 0b111 << PAGE_ATTR_INDEX_SHIFT;
/// Stage-1 Guarded Page (`GP`, bit 50) for `FEAT_BTI`.
pub const GP: u64 = 1 << 50;
/// Privileged Execute-Never (`PXN`, bit 53).
pub const PXN: u64 = 1 << 53;
/// Unprivileged Execute-Never (`UXN`, bit 54).
pub const UXN: u64 = 1 << 54;
/// 48-bit output physical address field (`bits [47:12]`).
pub const PT_ADDR_MASK: u64 = 0x0000_ffff_ffff_f000;

/// EL1 read-write, EL0 no-access (`AP[2:1] = 0b00`).
pub const AP_KERNEL_RW: u64 = 0b00 << 6;
/// EL1 read-only, EL0 no-access (`AP[2:1] = 0b10`).
pub const AP_KERNEL_RO: u64 = 0b10 << 6;
/// Access permission field mask (`AP[2:1]`, bits `[7:6]`).
pub const AP_MASK: u64 = 0b11 << 6;

/// Software-defined bit 55 marking a valid read-only copy-on-write leaf backed
/// by a shared image frame in `cow_images`.
pub const COW_BIT: u64 = 1 << 55;
/// Software-defined bit 56 marking an invalid (`VALID == 0`, `SWAP_MARKER == 0`)
/// demand-zero leaf whose zeroed frame is materialized lock-free on first
/// access.
pub const DEMAND_ZERO_BIT: u64 = 1 << 56;

/// Layout of the descriptor that replaces a swapped-out page.
///
/// Bit 0 clear makes the descriptor invalid, so the MMU ignores every other
/// bit and the whole 64 bits are ours. Bit 1 marks the entry as a swap entry,
/// keeping all-zero meaning "unmapped"; the 32-bit token sits above it in bits
/// `[33:2]`.
pub const SWAP_MARKER: u64 = 1 << 1;
/// Bit shift of the 32-bit [`SwapToken`] inside a swap descriptor.
pub const SWAP_TOKEN_SHIFT: u32 = 2;

/// Start of the 32 TiB user-VA window in `TTBR1_EL1`.
pub const USER_VA_BASE: usize = 0xFFFF_C000_0000_0000;
/// End of the 32 TiB user-VA window in `TTBR1_EL1`.
pub const USER_VA_END: usize = 0xFFFF_E000_0000_0000;
/// Second linear map of usable physical memory carrying
/// [`PAGE_ATTR_NORMAL_TAGGED_INDEX`] for MTE-tagged DMA pools.
pub const TAGGED_HHDM_BASE: usize = 0xFFFF_E000_0000_0000;
/// Maximum physical RAM span mapped into the tagged linear window (16 TiB).
pub const TAGGED_HHDM_SPAN_LIMIT: usize = 0x0000_1000_0000_0000;
const BLOCK_2M: usize = 2 * 1024 * 1024;

/// Encodes desired leaf `pte_flags` into an invalid demand-zero descriptor.
pub const fn demand_zero_descriptor(pte_flags: u64) -> u64 {
    DEMAND_ZERO_BIT | (pte_flags & !PAGE_DESCRIPTOR)
}

/// Returns `true` when `entry` is an invalid demand-zero leaf descriptor.
pub const fn is_demand_zero_descriptor(entry: u64) -> bool {
    entry & VALID == 0 && entry & SWAP_MARKER == 0 && entry & DEMAND_ZERO_BIT != 0
}

/// Encodes `token` into an invalid ARMv8-A Stage-1 swap descriptor.
pub const fn swap_descriptor(token: SwapToken) -> u64 {
    SWAP_MARKER | ((token.raw() as u64) << SWAP_TOKEN_SHIFT)
}

/// Decodes the [`SwapToken`] carried by an invalid swap descriptor, or `None`
/// for a valid descriptor, empty entry, demand-zero marker, or malformed bits.
pub const fn swap_descriptor_token(entry: u64) -> Option<SwapToken> {
    if entry & VALID != 0 || entry & SWAP_MARKER == 0 {
        return None;
    }
    let raw = entry >> SWAP_TOKEN_SHIFT;
    if raw > u32::MAX as u64 {
        return None;
    }
    SwapToken::new(raw as u32)
}

const _: () = {
    assert!(DEMAND_ZERO_BIT & PAGE_DESCRIPTOR == 0);
    assert!(DEMAND_ZERO_BIT & SWAP_MARKER == 0);
    assert!(DEMAND_ZERO_BIT & ATTR_INDEX_MASK == 0);
    assert!(DEMAND_ZERO_BIT & AP_MASK == 0);
    assert!(DEMAND_ZERO_BIT & SH_INNER == 0);
    assert!(DEMAND_ZERO_BIT & AF == 0);
    assert!(DEMAND_ZERO_BIT & PT_ADDR_MASK == 0);
    assert!(DEMAND_ZERO_BIT & GP == 0);
    assert!(DEMAND_ZERO_BIT & PXN == 0);
    assert!(DEMAND_ZERO_BIT & UXN == 0);
    assert!(DEMAND_ZERO_BIT & COW_BIT == 0);
    let dz = demand_zero_descriptor(AP_KERNEL_RW | PXN | UXN);
    assert!(is_demand_zero_descriptor(dz));
    assert!(dz & VALID == 0);
    assert!(dz & SWAP_MARKER == 0);
    assert!(swap_descriptor_token(dz).is_none());
    let Some(one) = SwapToken::new(1) else {
        panic!("1 is a valid swap token");
    };
    let Some(max) = SwapToken::new(u32::MAX) else {
        panic!("u32::MAX is a valid swap token");
    };
    assert!(matches!(swap_descriptor_token(swap_descriptor(one)), Some(t) if t.raw() == 1));
    assert!(matches!(swap_descriptor_token(swap_descriptor(max)), Some(t) if t.raw() == u32::MAX));
    assert!(!is_demand_zero_descriptor(swap_descriptor(one)));
    assert!(swap_descriptor_token(SWAP_MARKER | (1u64 << (SWAP_TOKEN_SHIFT + 32))).is_none());
};

const fn phys_fits_descriptor(phys: usize) -> bool {
    phys.is_multiple_of(PAGE) && ((phys as u64) & !PT_ADDR_MASK == 0)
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

/// Owned AArch64 Stage-1 user address space over machine `M`.
pub struct Aarch64UserAddressSpace<M> {
    machine: M,
    va_cursor: VaCursor,
    state: Mutex<AddressSpaceState>,
    /// Shared swap bookkeeping: swap-out ordering, frame lifecycle, rollback,
    /// orphan queue, and ageing walk. This crate supplies the ARMv8-A leaf
    /// encoding and TLB invalidation via [`SwapLeafFormat`].
    ///
    /// Lock order is `state` then `swap`'s orphan list; the drain takes only
    /// the orphan list.
    swap: SwapSpace,
}

#[derive(Clone, Copy)]
struct RelocationPage {
    virt: usize,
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

impl<M: Machine> Aarch64UserAddressSpace<M> {
    /// Creates a new user address space over `machine`.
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

    fn free_cow_batches(&self, batches: Vec<Box<[PhysFrame]>>) {
        for frames in batches {
            for frame in frames.iter() {
                self.machine.free_frame(frame.phys_addr());
            }
        }
    }

    /// Lock-free classification of a write permission fault on a user virtual
    /// address, safe from synchronous exception context.
    pub fn classify_write_fault(&self, addr: VirtAddr) -> WriteFaultAction {
        let virt = addr.page_floor().raw();
        if !(USER_VA_BASE..USER_VA_END).contains(&virt) {
            return WriteFaultAction::Unhandled;
        }
        let Some(entry) = self.leaf_entry(virt) else {
            return WriteFaultAction::Unhandled;
        };
        if entry & VALID == 0 {
            return WriteFaultAction::Unhandled;
        }
        if entry & COW_BIT != 0 {
            return WriteFaultAction::CopyOnWrite;
        }
        if entry & AP_MASK == AP_KERNEL_RW {
            return WriteFaultAction::StaleTlb;
        }
        WriteFaultAction::Unhandled
    }

    /// Lock-free check of whether `addr` lies in the user window and its leaf
    /// descriptor is currently `VALID`.
    pub fn is_page_present(&self, addr: VirtAddr) -> bool {
        let virt = addr.page_floor().raw();
        if !(USER_VA_BASE..USER_VA_END).contains(&virt) {
            return false;
        }
        self.leaf_entry(virt)
            .is_some_and(|entry| entry & VALID != 0)
    }

    /// Flushes stale TLB translations for the page containing `addr`.
    pub fn invalidate_local_page(&self, addr: VirtAddr) {
        self.machine.flush_tlb_pages(addr.page_floor().raw(), 1);
    }

    /// Where `frame` appears in the kernel's own map.
    pub fn kernel_alias(&self, frame: PhysFrame) -> VirtAddr {
        VirtAddr::new(self.machine.frame_pointer(frame.phys_addr()).addr())
    }

    /// Reads one table descriptor at `index` with `Acquire` ordering and
    /// returns the pointer to the child [`PageTable`] if valid.
    ///
    /// # Safety
    ///
    /// `table` must point to a live, 4 KiB-aligned [`PageTable`] whose storage
    /// remains valid for the lifetime of `&self`.
    unsafe fn child_table(&self, table: *mut PageTable, index: usize) -> Option<*mut PageTable> {
        let slot_index = index & (ENTRIES_PER_TABLE - 1);
        // SAFETY: the caller guarantees `table` is a live 4 KiB-aligned
        // `PageTable`, and `slot_index` is masked to `0..512`.
        let slot = unsafe { PageTable::slot_ptr(table, slot_index) };
        // SAFETY: `slot` points to a live, aligned `AtomicU64` descriptor in
        // `table`, which is never freed while the address space lives;
        // `Acquire` pairs with `ensure_table`'s `Release` store.
        let entry = unsafe { &*slot }.load(Ordering::Acquire);
        if entry & 0b11 != TABLE_DESCRIPTOR {
            return None;
        }
        Some(self.machine.table_pointer((entry & PT_ADDR_MASK) as usize))
    }

    /// Reads the level-3 descriptor for `virt` atomically with `Acquire`
    /// ordering whether or not it is valid.
    fn leaf_entry(&self, virt: usize) -> Option<u64> {
        let entry_ptr = self.leaf_ptr(virt)?;
        // SAFETY: `leaf_ptr` walked live tables, which are never freed while
        // the address space lives, to an aligned `AtomicU64` level-3 slot.
        Some(unsafe { &*entry_ptr }.load(Ordering::Acquire))
    }

    fn leaf_ptr(&self, virt: usize) -> Option<*const AtomicU64> {
        let l0 = self.root();
        // SAFETY: `root()` points to the live L0 `PageTable`.
        let l1 = unsafe { self.child_table(l0, virt >> 39) }?;
        // SAFETY: `l1` came from a valid L0 table descriptor.
        let l2 = unsafe { self.child_table(l1, virt >> 30) }?;
        // SAFETY: `l2` came from a valid L1 table descriptor.
        let l3 = unsafe { self.child_table(l2, virt >> 21) }?;
        let l3_index = (virt >> 12) & (ENTRIES_PER_TABLE - 1);
        // SAFETY: `l3` came from a valid L2 table descriptor and `l3_index < 512`.
        let slot = unsafe { PageTable::slot_ptr(l3, l3_index) };
        Some(slot)
    }

    /// Resolves an access-flag fault by setting [`AF`] with a compare-exchange
    /// loop. Returns `false` when the address is not a present page any more.
    ///
    /// Runs in trap context with no lock, so it races every writer of the
    /// descriptor (`detach`, `protect`, `decommit`).
    pub fn set_access_flag(&self, addr: VirtAddr) -> bool {
        let virt = addr.page_floor().raw();
        if !(USER_VA_BASE..USER_VA_END).contains(&virt) {
            return false;
        }
        let Some(entry_ptr) = self.leaf_ptr(virt) else {
            return false;
        };
        // SAFETY: `leaf_ptr` walked live tables that are never freed while
        // the address space lives to an aligned `AtomicU64` descriptor.
        let descriptor = unsafe { &*entry_ptr };
        let mut entry = descriptor.load(Ordering::Acquire);
        loop {
            if entry & VALID == 0 {
                return false;
            }
            if entry & AF != 0 {
                return true;
            }
            match descriptor.compare_exchange(
                entry,
                entry | AF,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(changed) => entry = changed,
            }
        }
        self.machine.flush_tlb_pages(virt, 1);
        true
    }

    fn carve_reservation(&self, byte_len: usize) -> Option<VirtRange> {
        self.state
            .lock()
            .reservations
            .reuse_free_range(byte_len)
            .or_else(|| self.va_cursor.carve(byte_len))
    }

    fn root(&self) -> *mut PageTable {
        self.machine.table_pointer(self.machine.root_table())
    }

    /// Ensures the child table at `parent[index]` exists, allocating a zeroed
    /// table frame through [`Machine::allocate_table`] if empty.
    ///
    /// Caller holds `self.state`.
    fn ensure_table(
        &self,
        parent: *mut PageTable,
        index: usize,
    ) -> Result<*mut PageTable, AddressSpaceError> {
        let slot_index = index & (ENTRIES_PER_TABLE - 1);
        // SAFETY: `parent` is a live 4 KiB-aligned `PageTable` and
        // `slot_index < 512`.
        let entry_ptr = unsafe { PageTable::slot_ptr(parent, slot_index) };
        // SAFETY: `entry_ptr` points to a live aligned `AtomicU64` descriptor
        // in `parent`, and the caller holds `self.state`.
        let descriptor = unsafe { &*entry_ptr };
        let entry = descriptor.load(Ordering::Acquire);
        if entry & 0b11 == TABLE_DESCRIPTOR {
            let phys = (entry & PT_ADDR_MASK) as usize;
            return Ok(self.machine.table_pointer(phys));
        }
        assert!(
            entry & VALID == 0,
            "AArch64 user-VA L? index {slot_index:#x} collides with a non-table descriptor ({entry:#x})"
        );
        let phys = self
            .machine
            .allocate_table()
            .ok_or(AddressSpaceError::PageTableExhausted)?;
        assert!(
            phys_fits_descriptor(phys),
            "AArch64 page-table frame {phys:#x} is misaligned or outside PT_ADDR_MASK"
        );
        let new_descriptor = (phys as u64) | TABLE_DESCRIPTOR;
        // Release store publishes the freshly zeroed child table before any
        // lock-free `child_table` / `leaf_ptr` walk can follow this entry.
        descriptor.store(new_descriptor, Ordering::Release);
        self.machine.barrier_after_table_write();
        Ok(self.machine.table_pointer(phys))
    }

    /// Builds every table level above the leaf for `virt`, leaving the leaf
    /// entry itself absent. Caller holds `self.state`.
    fn ensure_leaf_table(&self, virt: usize) -> Result<*mut PageTable, AddressSpaceError> {
        let l0 = self.root();
        let l1 = self.ensure_table(l0, (virt >> 39) & 0x1ff)?;
        let l2 = self.ensure_table(l1, (virt >> 30) & 0x1ff)?;
        self.ensure_table(l2, (virt >> 21) & 0x1ff)
    }

    /// Unmaps every page of `virt` a demand commit mapped, leaving the pages
    /// nothing ever faulted on alone.
    fn unmap_demand_pages(&self, virt: VirtRange) {
        let mut batch = [(0usize, 0u64); TLB_DECOMMIT_BATCH_PAGES];
        let mut batch_count = 0;
        for offset in (0..virt.byte_len).step_by(PAGE) {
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

    /// Maps every usable physical memory region from `memory_map` into
    /// `[TAGGED_HHDM_BASE..)` with [`PAGE_ATTR_NORMAL_TAGGED_INDEX`], using
    /// 2 MiB blocks for aligned interior spans and 4 KiB pages for unaligned
    /// edges, returning the highest mapped physical end address.
    pub fn map_tagged_memory<B: BootMemoryMap>(&self, memory_map: &B) -> usize {
        let _guard = self.state.lock();
        let attr = (PAGE_ATTR_NORMAL_TAGGED_INDEX << PAGE_ATTR_INDEX_SHIFT)
            | AP_KERNEL_RW
            | SH_INNER
            | AF
            | PXN
            | UXN;
        let l0 = self.root();
        let mut max_end = 0usize;
        for region in memory_map.regions() {
            if region.kind != BootMemoryKind::Usable {
                continue;
            }
            let start = usize::try_from(region.start)
                .unwrap_or_else(|_| panic!("AArch64 usable RAM start does not fit usize"));
            let end = usize::try_from(region.end)
                .unwrap_or_else(|_| panic!("AArch64 usable RAM end does not fit usize"));
            let start = (start + PAGE - 1) & !(PAGE - 1);
            let end = end & !(PAGE - 1);
            if start >= end {
                continue;
            }
            assert!(
                end <= TAGGED_HHDM_SPAN_LIMIT,
                "AArch64 usable RAM end {end:#x} exceeds tagged direct-map window"
            );
            max_end = max_end.max(end);
            let mut phys = start;
            while phys < end {
                let virt = TAGGED_HHDM_BASE + phys;
                if phys.is_multiple_of(BLOCK_2M) && end - phys >= BLOCK_2M {
                    let l1 = self
                        .ensure_table(l0, (virt >> 39) & 0x1ff)
                        .expect("AArch64 tagged-view L1 table allocation failed");
                    let l2 = self
                        .ensure_table(l1, (virt >> 30) & 0x1ff)
                        .expect("AArch64 tagged-view L2 table allocation failed");
                    let l2_index = (virt >> 21) & 0x1ff;
                    // SAFETY: `l2` is a live 4 KiB-aligned table and `l2_index < 512`.
                    let entry_ptr = unsafe { PageTable::slot_ptr(l2, l2_index) };
                    // SAFETY: `entry_ptr` is a live aligned `AtomicU64` slot under `state`.
                    let descriptor = unsafe { &*entry_ptr };
                    let existing = descriptor.load(Ordering::Acquire);
                    assert!(
                        existing & VALID == 0,
                        "AArch64 tagged view 2 MiB block at {virt:#x} collided with {existing:#x}"
                    );
                    descriptor.store((phys as u64) | attr | BLOCK_DESCRIPTOR, Ordering::Release);
                    phys += BLOCK_2M;
                } else {
                    let l1 = self
                        .ensure_table(l0, (virt >> 39) & 0x1ff)
                        .expect("AArch64 tagged-view L1 table allocation failed");
                    let l2 = self
                        .ensure_table(l1, (virt >> 30) & 0x1ff)
                        .expect("AArch64 tagged-view L2 table allocation failed");
                    let l3 = self
                        .ensure_table(l2, (virt >> 21) & 0x1ff)
                        .expect("AArch64 tagged-view L3 table allocation failed");
                    let l3_index = (virt >> 12) & 0x1ff;
                    // SAFETY: `l3` is a live 4 KiB-aligned table and `l3_index < 512`.
                    let entry_ptr = unsafe { PageTable::slot_ptr(l3, l3_index) };
                    // SAFETY: `entry_ptr` is a live aligned `AtomicU64` slot under `state`.
                    let descriptor = unsafe { &*entry_ptr };
                    let existing = descriptor.load(Ordering::Acquire);
                    assert!(
                        existing & VALID == 0,
                        "AArch64 tagged view 4 KiB page at {virt:#x} collided with {existing:#x}"
                    );
                    descriptor.store((phys as u64) | attr | PAGE_DESCRIPTOR, Ordering::Release);
                    phys += PAGE;
                }
            }
        }
        self.machine.barrier_after_descriptor_write();
        max_end
    }

    /// Maps `physical_base..physical_base + size` as Device-nGnRnE 2 MiB
    /// blocks in the higher-half direct map using machine-allocated page
    /// tables, returning `physical_base + physical_memory_offset`.
    pub fn map_device_mmio(
        &self,
        physical_base: usize,
        size: usize,
        physical_memory_offset: usize,
    ) -> usize {
        assert!(size != 0, "AArch64 device MMIO range has zero size");
        let end = physical_base.checked_add(size).unwrap_or_else(|| {
            panic!("AArch64 device MMIO range overflow at {physical_base:#x}+{size:#x}")
        });
        let _state = self.state.lock();
        let l0 = self.root();
        let device_attr = PAGE_ATTR_DEVICE_INDEX << PAGE_ATTR_INDEX_SHIFT;
        let attr = device_attr | AF | PXN | UXN;
        let mut mapped_any = false;
        let mut block = physical_base & !(BLOCK_2M - 1);
        while block < end {
            let virt = block
                .checked_add(physical_memory_offset)
                .unwrap_or_else(|| {
                    panic!("AArch64 device MMIO HHDM address overflow at {block:#x}")
                });
            assert!(
                virt < USER_VA_BASE,
                "AArch64 device MMIO {block:#x} mapped at {virt:#x} collides with user VA window"
            );
            let l1 = self
                .ensure_table(l0, (virt >> 39) & 0x1ff)
                .expect("AArch64 device MMIO L1 table allocation failed");
            let l2 = self
                .ensure_table(l1, (virt >> 30) & 0x1ff)
                .expect("AArch64 device MMIO L2 table allocation failed");
            let l2_index = (virt >> 21) & 0x1ff;
            // SAFETY: `l2` is a live 4 KiB-aligned level-2 table and `l2_index < 512`.
            let slot = unsafe { PageTable::slot_ptr(l2, l2_index) };
            // SAFETY: `slot` is a live aligned `AtomicU64` slot under `state`.
            let descriptor = unsafe { &*slot };
            let existing = descriptor.load(Ordering::Acquire);
            if existing & VALID != 0 {
                assert!(
                    existing & 0b11 == BLOCK_DESCRIPTOR,
                    "AArch64 device MMIO 2 MiB block at {virt:#x} collided with a page table ({existing:#x})"
                );
                assert!(
                    (existing & PT_ADDR_MASK) as usize == block
                        && (existing & ATTR_INDEX_MASK) == device_attr,
                    "AArch64 device MMIO 2 MiB block at {virt:#x} collided with {existing:#x}"
                );
            } else {
                descriptor.store((block as u64) | attr | BLOCK_DESCRIPTOR, Ordering::Release);
                mapped_any = true;
            }
            block = block.checked_add(BLOCK_2M).unwrap_or_else(|| {
                panic!("AArch64 device MMIO block iteration overflow at {block:#x}")
            });
        }
        if mapped_any {
            self.machine.barrier_after_descriptor_write();
        }
        physical_base
            .checked_add(physical_memory_offset)
            .unwrap_or_else(|| {
                panic!("AArch64 device MMIO virtual address overflow at {physical_base:#x}")
            })
    }

    fn map_4k_no_flush(
        &self,
        virt: usize,
        phys: usize,
        flags: u64,
    ) -> Result<(), AddressSpaceError> {
        if !phys_fits_descriptor(phys) {
            return Err(AddressSpaceError::Misaligned);
        }
        let l3 = self.ensure_leaf_table(virt)?;
        let l3_index = (virt >> 12) & 0x1ff;
        // SAFETY: `l3` is a live 4 KiB-aligned level-3 table and `l3_index < 512`.
        let entry_ptr = unsafe { PageTable::slot_ptr(l3, l3_index) };
        // SAFETY: `entry_ptr` is a live aligned `AtomicU64` descriptor under `state`.
        let descriptor = unsafe { &*entry_ptr };
        let entry = descriptor.load(Ordering::Acquire);
        if entry & VALID != 0 || is_demand_zero_descriptor(entry) {
            return Err(AddressSpaceError::Overlap);
        }
        let new_descriptor = (phys as u64) | flags | PAGE_DESCRIPTOR | AF | SH_INNER;
        descriptor.store(new_descriptor, Ordering::Release);
        Ok(())
    }

    fn map_demand_zero_pages(
        &self,
        virt: VirtRange,
        pte_flags: u64,
    ) -> Result<(), AddressSpaceError> {
        let marker = demand_zero_descriptor(pte_flags);
        let start = virt.start.raw();
        let end = start
            .checked_add(virt.byte_len)
            .unwrap_or_else(|| panic!("AArch64 user VA range {virt:?} overflows"));
        let mut cursor = start;
        let mut marked_pages = 0usize;

        while cursor < end {
            let block_start = cursor & !(LEAF_TABLE_SPAN - 1);
            let block_end = block_start.saturating_add(LEAF_TABLE_SPAN).min(end);
            let l3 = match self.ensure_leaf_table(cursor) {
                Ok(table) => table,
                Err(error) => {
                    self.rollback_partial_demand_zero(start, marked_pages);
                    return Err(error);
                }
            };
            let first_slot = (cursor - block_start) / PAGE;
            let page_count = (block_end - cursor) / PAGE;
            for offset in 0..page_count {
                let slot_index = first_slot + offset;
                // SAFETY: `l3` is a live 4 KiB-aligned level-3 table and
                // `slot_index < 512`.
                let entry_ptr = unsafe { PageTable::slot_ptr(l3, slot_index) };
                // SAFETY: `entry_ptr` is a live aligned `AtomicU64` descriptor under `state`.
                let descriptor = unsafe { &*entry_ptr };
                let existing = descriptor.load(Ordering::Acquire);
                if existing != 0 {
                    self.rollback_partial_demand_zero(start, marked_pages);
                    return Err(AddressSpaceError::Overlap);
                }
                descriptor.store(marker, Ordering::Release);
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
        self.unmap_demand_pages(VirtRange::new(VirtAddr::new(start), marked_pages * PAGE));
    }

    fn count_present_private_bytes(&self, virt: VirtRange) -> u64 {
        let mut pages = 0u64;
        for offset in (0..virt.byte_len).step_by(PAGE) {
            if let Some(entry) = self.leaf_entry(virt.start.raw() + offset)
                && entry & VALID != 0
                && entry & COW_BIT == 0
            {
                pages += 1;
            }
        }
        pages * PAGE as u64
    }

    /// Lock-free resolution of a translation fault on a demand-zero leaf.
    pub fn resolve_demand_zero_fault(
        &self,
        addr: VirtAddr,
        is_write: bool,
        is_exec: bool,
    ) -> Result<bool, AddressSpaceError> {
        let page_va = addr.page_floor();
        if !(USER_VA_BASE..USER_VA_END).contains(&page_va.raw()) {
            return Ok(false);
        }
        let Some(entry_ptr) = self.leaf_ptr(page_va.raw()) else {
            return Ok(false);
        };
        // SAFETY: `leaf_ptr` walked live tables that are never freed while the
        // address space lives to an aligned `AtomicU64` descriptor.
        let descriptor = unsafe { &*entry_ptr };
        let mut raw = descriptor.load(Ordering::Acquire);
        if !is_demand_zero_descriptor(raw) {
            return Ok(false);
        }
        if (is_write && raw & AP_MASK != AP_KERNEL_RW) || (is_exec && raw & PXN != 0) {
            return Ok(false);
        }

        let phys = self.machine.allocate_frame()?;
        if !phys_fits_descriptor(phys) {
            self.machine.free_frame(phys);
            return Err(AddressSpaceError::Misaligned);
        }
        let mut icache_synced = false;
        if raw & PXN == 0 {
            self.machine
                .make_instructions_coherent(self.machine.frame_pointer(phys).cast_const(), PAGE);
            icache_synced = true;
        }
        self.machine.barrier_before_descriptor_write();

        loop {
            let pte_flags = raw & !DEMAND_ZERO_BIT;
            let valid = (phys as u64) | pte_flags | PAGE_DESCRIPTOR | AF | SH_INNER;
            match descriptor.compare_exchange(raw, valid, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    self.machine.barrier_after_descriptor_write();
                    return Ok(true);
                }
                Err(observed) => {
                    if is_demand_zero_descriptor(observed) {
                        if (is_write && observed & AP_MASK != AP_KERNEL_RW)
                            || (is_exec && observed & PXN != 0)
                        {
                            self.machine.free_frame(phys);
                            return Ok(false);
                        }
                        if observed & PXN == 0 && !icache_synced {
                            self.machine.make_instructions_coherent(
                                self.machine.frame_pointer(phys).cast_const(),
                                PAGE,
                            );
                            icache_synced = true;
                            self.machine.barrier_before_descriptor_write();
                        }
                        raw = observed;
                        continue;
                    }
                    self.machine.free_frame(phys);
                    if observed & VALID != 0 {
                        self.machine.flush_tlb_pages(page_va.raw(), 1);
                        return Ok(true);
                    }
                    return Ok(false);
                }
            }
        }
    }

    fn unmap_4k_no_flush(&self, virt: usize) -> Result<UnmapLeaf, AddressSpaceError> {
        let entry_ptr = self.leaf_ptr(virt).ok_or(AddressSpaceError::NotCommitted)?;
        // SAFETY: `leaf_ptr` walked live tables to an aligned `AtomicU64`
        // level-3 descriptor, and the caller holds `self.state`.
        let descriptor = unsafe { &*entry_ptr };
        let mut entry = descriptor.load(Ordering::Acquire);
        loop {
            if is_demand_zero_descriptor(entry) {
                match descriptor.compare_exchange_weak(
                    entry,
                    0,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return Ok(UnmapLeaf::DemandZero),
                    Err(observed) => {
                        entry = observed;
                        continue;
                    }
                }
            }
            if entry & VALID == 0 {
                return Err(AddressSpaceError::NotCommitted);
            }
            let prev = descriptor.swap(0, Ordering::AcqRel);
            return Ok(UnmapLeaf::Present(prev));
        }
    }

    /// Rewrites the permissions of the leaf at `virt`, returning what kind of
    /// leaf it replaced so callers flush only present leaves and can roll back
    /// partial passes accurately.
    fn protect_4k_no_flush(
        &self,
        virt: usize,
        flags: u64,
    ) -> Result<ProtectLeaf, AddressSpaceError> {
        let entry_ptr = self.leaf_ptr(virt).ok_or(AddressSpaceError::NotCommitted)?;
        // SAFETY: `leaf_ptr` walked live tables to an aligned `AtomicU64`
        // level-3 descriptor, and the caller holds `self.state`.
        let descriptor = unsafe { &*entry_ptr };
        let new_dz = demand_zero_descriptor(flags);
        let mut entry = descriptor.load(Ordering::Acquire);
        loop {
            if entry & VALID == 0 {
                if swap_descriptor_token(entry).is_some() {
                    return Ok(ProtectLeaf::Swapped);
                }
                if is_demand_zero_descriptor(entry) {
                    match descriptor.compare_exchange_weak(
                        entry,
                        new_dz,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => return Ok(ProtectLeaf::DemandZero(entry)),
                        Err(observed) => {
                            entry = observed;
                            continue;
                        }
                    }
                }
                return Err(AddressSpaceError::NotCommitted);
            }
            let phys = entry & PT_ADDR_MASK;
            // The memory type is not a permission: a substituted device region
            // keeps the attribute index it was mapped with. A copy-on-write
            // leaf must remain hardware read-only until a store breaks it.
            let effective_flags = (flags & !ATTR_INDEX_MASK) | (entry & ATTR_INDEX_MASK);
            let effective_flags = if entry & COW_BIT != 0 {
                (effective_flags & !AP_MASK) | AP_KERNEL_RO | COW_BIT
            } else {
                effective_flags
            };
            let new_descriptor = phys | effective_flags | PAGE_DESCRIPTOR | AF | SH_INNER;
            match descriptor.compare_exchange_weak(
                entry,
                new_descriptor,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(ProtectLeaf::Present(entry)),
                Err(observed) => entry = observed,
            }
        }
    }

    fn translate_4k(&self, virt: usize) -> Option<u64> {
        let entry = self.leaf_entry(virt)?;
        if entry & VALID == 0 {
            return None;
        }
        Some(entry)
    }

    fn replace_4k_no_flush(&self, virt: usize, new_entry: u64) -> Result<u64, AddressSpaceError> {
        let entry_ptr = self.leaf_ptr(virt).ok_or(AddressSpaceError::NotCommitted)?;
        // SAFETY: `leaf_ptr` walked live tables to an aligned `AtomicU64`
        // level-3 descriptor, and the caller holds `self.state`.
        let descriptor = unsafe { &*entry_ptr };
        let old_entry = descriptor.load(Ordering::Acquire);
        if old_entry & VALID == 0 {
            return Err(AddressSpaceError::NotCommitted);
        }
        descriptor.store(new_entry, Ordering::Release);
        Ok(old_entry)
    }

    fn replace_4k(&self, virt: usize, new_entry: u64) -> Result<u64, AddressSpaceError> {
        let old_entry = self.replace_4k_no_flush(virt, new_entry)?;
        self.machine.flush_tlb_pages(virt, 1);
        Ok(old_entry)
    }

    fn dealloc_user_frame(&self, entry: u64) {
        let phys = (entry & PT_ADDR_MASK) as usize;
        self.machine.free_frame(phys);
    }

    fn build_relocation_plan(
        &self,
        virt: VirtRange,
    ) -> Result<Vec<RelocationPage>, AddressSpaceError> {
        let mut pages: Vec<RelocationPage> = Vec::new();
        for offset in (0..virt.byte_len).step_by(PAGE) {
            let virt_addr = virt.start.raw() + offset;
            let Some(old_entry) = self.leaf_entry(virt_addr) else {
                for page in pages {
                    self.machine.free_frame(page.new_phys);
                }
                return Err(AddressSpaceError::NotCommitted);
            };
            if is_demand_zero_descriptor(old_entry) {
                continue;
            }
            if old_entry & VALID == 0 {
                for page in pages {
                    self.machine.free_frame(page.new_phys);
                }
                return Err(AddressSpaceError::NotCommitted);
            }
            if old_entry & COW_BIT != 0 {
                continue;
            }
            let old_phys = (old_entry & PT_ADDR_MASK) as usize;
            let new_phys = match self.machine.allocate_frame_beside(old_phys) {
                Ok(phys) => phys,
                Err(error) => {
                    for page in pages {
                        self.machine.free_frame(page.new_phys);
                    }
                    return Err(error);
                }
            };
            if !phys_fits_descriptor(new_phys) {
                self.machine.free_frame(new_phys);
                for page in pages {
                    self.machine.free_frame(page.new_phys);
                }
                return Err(AddressSpaceError::Misaligned);
            }
            let src = self.machine.frame_pointer(old_phys).cast_const();
            let dst = self.machine.frame_pointer(new_phys);
            // SAFETY: `old_phys` is a live committed frame and `new_phys` is a
            // freshly allocated disjoint frame; both machine pointers are valid
            // for `PAGE` bytes.
            unsafe {
                ptr::copy_nonoverlapping(src, dst, PAGE);
            }
            pages.push(RelocationPage {
                virt: virt_addr,
                old_entry,
                new_phys,
            });
        }
        Ok(pages)
    }

    fn rollback_relocation(&self, pages: &[RelocationPage], installed: usize) {
        for page in pages[..installed].iter().rev() {
            self.replace_4k(page.virt, page.old_entry)
                .unwrap_or_else(|error| {
                    panic!(
                        "AArch64 AddressSpace::relocate rollback failed at {:#x}: {error}",
                        page.virt
                    )
                });
        }
        for page in pages {
            self.machine.free_frame(page.new_phys);
        }
    }

    fn rollback_partial_commit(&self, start: usize, mapped_pages: usize) {
        let mut batch = [(0usize, 0u64); TLB_DECOMMIT_BATCH_PAGES];
        let mut batch_count = 0;
        for page in 0..mapped_pages {
            let virt = start + page * PAGE;
            let entry = match self.unmap_4k_no_flush(virt) {
                Ok(UnmapLeaf::Present(entry)) => entry,
                Ok(UnmapLeaf::DemandZero) => continue,
                Err(error) => {
                    panic!("AArch64 AddressSpace::commit rollback failed at {virt:#x}: {error}")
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

    /// Puts back the leaves the forward pass rewrote. `old_entries` holds one
    /// slot per page from `start`; swap leaves are untouched and demand-zero
    /// leaves are restored atomically.
    fn rollback_partial_protect(&self, start: usize, old_entries: &[ProtectLeaf]) {
        for (page, leaf_kind) in old_entries.iter().copied().enumerate().rev() {
            let virt = start + page * PAGE;
            match leaf_kind {
                ProtectLeaf::Swapped => continue,
                ProtectLeaf::DemandZero(old_dz) => {
                    let Some(entry_ptr) = self.leaf_ptr(virt) else {
                        continue;
                    };
                    // SAFETY: `leaf_ptr` walked live tables under `state`.
                    let descriptor = unsafe { &*entry_ptr };
                    let mut raw = descriptor.load(Ordering::Acquire);
                    loop {
                        if is_demand_zero_descriptor(raw) {
                            match descriptor.compare_exchange_weak(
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
                        if raw & VALID != 0 {
                            let phys = raw & PT_ADDR_MASK;
                            let restored = phys
                                | (old_dz & !DEMAND_ZERO_BIT)
                                | PAGE_DESCRIPTOR
                                | AF
                                | SH_INNER;
                            match descriptor.compare_exchange_weak(
                                raw,
                                restored,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            ) {
                                Ok(_) => {
                                    self.machine.flush_tlb_pages(virt, 1);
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
                    self.replace_4k(virt, entry).unwrap_or_else(|error| {
                        panic!(
                            "AArch64 AddressSpace::protect rollback failed at {virt:#x}: {error}"
                        )
                    });
                }
            }
        }
    }

    fn decommit_mapped_range(&self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        let mut batch = [(0usize, 0u64); TLB_DECOMMIT_BATCH_PAGES];
        let mut batch_count = 0;
        for offset in (0..virt.byte_len).step_by(PAGE) {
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
        let mut pages = [0usize; TLB_DECOMMIT_BATCH_PAGES];
        for (dst, &(page, _)) in pages.iter_mut().zip(batch.iter()) {
            *dst = page;
        }
        self.machine.flush_tlb_sparse(&pages[..batch.len()]);
        for &(_, entry) in batch {
            if entry & COW_BIT == 0 {
                self.dealloc_user_frame(entry);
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

    /// The leaf pointer of every page of `virt`, when every one of them is a
    /// valid descriptor. Nothing is changed.
    fn present_leaf_ptrs(
        &self,
        virt: VirtRange,
    ) -> Result<Vec<*const AtomicU64>, AddressSpaceError> {
        let mut leaves = Vec::with_capacity(virt.byte_len / PAGE);
        for offset in (0..virt.byte_len).step_by(PAGE) {
            let leaf = self
                .leaf_ptr(virt.start.raw() + offset)
                .ok_or(AddressSpaceError::NotCommitted)?;
            // SAFETY: the pointer came from a walk of live tables that are
            // never freed while the address space lives.
            let entry = unsafe { &*leaf }.load(Ordering::Acquire);
            if entry & VALID == 0 {
                return Err(AddressSpaceError::NotCommitted);
            }
            leaves.push(leaf);
        }
        Ok(leaves)
    }

    /// The leaf pointer of every page of `virt`, when every one of them is a
    /// valid descriptor, a swap descriptor, or a demand-zero marker. Nothing
    /// is changed.
    fn substitutable_leaf_ptrs(
        &self,
        virt: VirtRange,
    ) -> Result<Vec<*const AtomicU64>, AddressSpaceError> {
        let mut leaves = Vec::with_capacity(virt.byte_len / PAGE);
        for offset in (0..virt.byte_len).step_by(PAGE) {
            let leaf = self
                .leaf_ptr(virt.start.raw() + offset)
                .ok_or(AddressSpaceError::NotCommitted)?;
            // SAFETY: as in `present_leaf_ptrs`.
            let entry = unsafe { &*leaf }.load(Ordering::Acquire);
            if entry & VALID == 0
                && swap_descriptor_token(entry).is_none()
                && !is_demand_zero_descriptor(entry)
            {
                return Err(AddressSpaceError::NotCommitted);
            }
            leaves.push(leaf);
        }
        Ok(leaves)
    }

    /// Drops the leaves of a substituted range without freeing any frame, and
    /// shoots the range down across all processors before returning.
    fn drop_substituted_leaves(&self, virt: VirtRange) {
        let mut dropped = false;
        for offset in (0..virt.byte_len).step_by(PAGE) {
            dropped |= matches!(
                self.unmap_4k_no_flush(virt.start.raw() + offset),
                Ok(UnmapLeaf::Present(_))
            );
        }
        if dropped {
            self.machine
                .flush_tlb_pages(virt.start.raw(), virt.byte_len / PAGE);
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

    /// Rewrites the leaves of the committed or swapped-out, unsubstituted
    /// `virt` to `physical` with `pte_flags`, using ARMv8-A break-before-make,
    /// frees the replaced user frames after TLB invalidation, and marks the
    /// range substituted.
    fn substitute_leaves(
        &self,
        virt: VirtRange,
        physical: usize,
        pte_flags: u64,
    ) -> Result<(), AddressSpaceError> {
        let last_phys = physical
            .checked_add(virt.byte_len.saturating_sub(PAGE))
            .ok_or(AddressSpaceError::Misaligned)?;
        if !phys_fits_descriptor(physical) || !phys_fits_descriptor(last_phys) {
            return Err(AddressSpaceError::Misaligned);
        }
        let mut state = self.state.lock();
        state.reservations.check_substitutable(virt)?;
        let leaves = self.substitutable_leaf_ptrs(virt)?;
        let mut replaced = Vec::with_capacity(leaves.len());
        let mut had_valid = false;
        // Break before make: the output address and memory type both change.
        for &leaf in &leaves {
            // SAFETY: as in `present_leaf_ptrs`, and `state` is held.
            let entry = unsafe { &*leaf }.swap(0, Ordering::AcqRel);
            if entry & VALID != 0 {
                had_valid = true;
                if entry & COW_BIT == 0 {
                    replaced.push(entry);
                }
            }
        }
        if had_valid {
            self.machine
                .flush_tlb_pages(virt.start.raw(), virt.byte_len / PAGE);
        }
        for (index, leaf) in leaves.into_iter().enumerate() {
            let new_entry =
                ((physical + index * PAGE) as u64) | pte_flags | PAGE_DESCRIPTOR | AF | SH_INNER;
            // SAFETY: as above.
            unsafe { &*leaf }.store(new_entry, Ordering::Release);
        }
        self.machine.barrier_after_descriptor_write();
        for entry in replaced {
            self.dealloc_user_frame(entry);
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
        let pte_flags = self.page_flags_to_pte(flags)?;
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
        let pte_flags = self.page_flags_to_pte(flags)?;
        state.precheck_commit(virt)?;
        self.swap.discard(self, state.take_swap_entries_in(virt));

        let mut mapped_pages = 0;
        for offset in (0..virt.byte_len).step_by(PAGE) {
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
        if mapped_pages != 0 {
            self.machine.flush_tlb_pages(virt.start.raw(), mapped_pages);
        }

        let owner = self.machine.current_owner();
        self.swap
            .discard(self, state.record_commit(virt, flags, owner)?);
        Ok(())
    }

    fn page_flags_to_pte(&self, flags: PageFlags) -> Result<u64, AddressSpaceError> {
        if flags.is_empty() {
            return Err(AddressSpaceError::InvalidFlags);
        }
        let attr_index = if flags.contains(PageFlags::TAGGED) {
            if !self.machine.allocation_tags_checking() {
                return Err(AddressSpaceError::InvalidFlags);
            }
            PAGE_ATTR_NORMAL_TAGGED_INDEX
        } else {
            PAGE_ATTR_NORMAL_INDEX
        };
        let mut pte = (attr_index << PAGE_ATTR_INDEX_SHIFT) | PXN | UXN;
        if flags.contains(PageFlags::WRITE) {
            pte |= AP_KERNEL_RW;
        } else {
            pte |= AP_KERNEL_RO;
        }
        if flags.contains(PageFlags::EXECUTE) {
            pte &= !PXN;
            if self.machine.bti_enabled() {
                pte |= GP;
            }
        }
        Ok(pte)
    }

    fn device_pte(attributes: DeviceRegionAttributes) -> u64 {
        let index = match attributes.kind {
            MemoryKind::Device => PAGE_ATTR_DEVICE_INDEX,
            MemoryKind::Normal => PAGE_ATTR_NORMAL_INDEX,
            MemoryKind::WriteCombining => PAGE_ATTR_NORMAL_NC_INDEX,
        };
        let access = if attributes.writable {
            AP_KERNEL_RW
        } else {
            AP_KERNEL_RO
        };
        (index << PAGE_ATTR_INDEX_SHIFT) | PXN | UXN | access
    }

    fn free_pinned_run(&self, phys: usize, bytes: usize, align: usize) {
        let layout = Layout::from_size_align(bytes, align)
            .unwrap_or_else(|_| panic!("AArch64 pinned run has an invalid layout"));
        self.machine.free_run(phys, layout);
    }

    fn protect_locked(
        &self,
        state: &mut ReservationTracker,
        virt: VirtRange,
        flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        let pte_flags = self.page_flags_to_pte(flags)?;
        state.ensure_committed(virt)?;
        let mut first_present: Option<usize> = None;
        let mut last_present = 0usize;
        let mut old_entries: Vec<ProtectLeaf> = Vec::new();
        for offset in (0..virt.byte_len).step_by(PAGE) {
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
            let pages = (last_present - first) / PAGE + 1;
            self.machine.flush_tlb_pages(first, pages);
        }
        state.record_protect(virt, flags)?;
        Ok(())
    }
}

impl<M: Machine> SwapLeafFormat for Aarch64UserAddressSpace<M> {
    fn swapped_token(&self, addr: VirtAddr) -> Option<SwapToken> {
        let virt = addr.page_floor().raw();
        if !(USER_VA_BASE..USER_VA_END).contains(&virt) {
            return None;
        }
        swap_descriptor_token(self.leaf_entry(virt)?)
    }

    fn detach(
        &self,
        _tracker: &ReservationTracker,
        addr: VirtAddr,
        token: SwapToken,
    ) -> Result<NonNull<u8>, AddressSpaceError> {
        if let Some(current) = self.leaf_entry(addr.raw())
            && current & COW_BIT != 0
        {
            return Err(AddressSpaceError::Substituted);
        }
        let old_entry = self.replace_4k_no_flush(addr.raw(), swap_descriptor(token))?;
        let frame = self
            .machine
            .frame_pointer((old_entry & PT_ADDR_MASK) as usize);
        Ok(NonNull::new(frame)
            .unwrap_or_else(|| panic!("AArch64 swap-out found a null pointer for a frame")))
    }

    fn detached(&self, start: VirtAddr, pages: usize) {
        self.machine.flush_tlb_pages(start.raw(), pages);
    }

    fn attach(
        &self,
        _tracker: &ReservationTracker,
        addr: VirtAddr,
        expected: SwapToken,
        frame: NonNull<u8>,
        flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        let pte_flags = self.page_flags_to_pte(flags)?;
        let entry_ptr = self
            .leaf_ptr(addr.raw())
            .ok_or(AddressSpaceError::NotSwapped)?;
        // SAFETY: the walk above ran through live tables, and `state` is held.
        let descriptor = unsafe { &*entry_ptr };
        let current = descriptor.load(Ordering::Acquire);
        if swap_descriptor_token(current) != Some(expected) {
            return Err(AddressSpaceError::NotSwapped);
        }
        let phys = self
            .machine
            .physical_address(frame)
            .ok_or(AddressSpaceError::Misaligned)?;
        if !phys_fits_descriptor(phys) {
            return Err(AddressSpaceError::Misaligned);
        }
        let new_descriptor = (phys as u64) | pte_flags | PAGE_DESCRIPTOR | AF | SH_INNER;
        if flags.contains(PageFlags::EXECUTE) {
            self.machine
                .make_instructions_coherent(frame.as_ptr().cast_const(), PAGE);
        }
        self.machine.barrier_before_descriptor_write();
        descriptor.store(new_descriptor, Ordering::Release);
        self.machine.barrier_after_descriptor_write();
        Ok(())
    }

    fn clear_swapped(&self, addr: VirtAddr) {
        let Some(entry_ptr) = self.leaf_ptr(addr.raw()) else {
            return;
        };
        // SAFETY: as in `attach`.
        let descriptor = unsafe { &*entry_ptr };
        let entry = descriptor.load(Ordering::Acquire);
        if swap_descriptor_token(entry).is_none() {
            return;
        }
        descriptor.store(0, Ordering::Release);
    }

    fn test_and_clear_accessed(&self, addr: VirtAddr) -> Option<PageAge> {
        let entry_ptr = self.leaf_ptr(addr.raw())?;
        // SAFETY: as in `attach`.
        let descriptor = unsafe { &*entry_ptr };
        let entry = descriptor.load(Ordering::Acquire);
        if entry & VALID == 0 || entry & COW_BIT != 0 {
            return None;
        }
        let previous = descriptor.fetch_and(!AF, Ordering::AcqRel);
        Some(if previous & AF != 0 {
            PageAge::Hot
        } else {
            PageAge::Cold
        })
    }

    fn accessed_cleared(&self, start: VirtAddr, pages: usize) {
        self.machine.flush_tlb_pages(start.raw(), pages);
    }
}

impl<M: InstalledMachine> InstalledAddressSpace for Aarch64UserAddressSpace<M> {
    fn installed() -> &'static Self {
        M::installed()
    }

    fn decommit_committed_subranges(&self, range: VirtRange) -> Result<(), AddressSpaceError> {
        Aarch64UserAddressSpace::decommit_committed_subranges(self, range)
    }

    fn ensure_accessible_subranges(
        &self,
        range: VirtRange,
        flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        Aarch64UserAddressSpace::ensure_accessible_subranges(self, range, flags)
    }

    fn ensure_demand_zero_subranges(
        &self,
        range: VirtRange,
        flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        Aarch64UserAddressSpace::ensure_demand_zero_subranges(self, range, flags)
    }
}

impl<M: Machine> AddressSpace for Aarch64UserAddressSpace<M> {
    fn reserve(&self, byte_len: usize) -> Result<VirtRange, AddressSpaceError> {
        if byte_len == 0 {
            return Err(AddressSpaceError::EmptyRange);
        }
        if !byte_len.is_multiple_of(PAGE) {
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
        for region in &released.committed {
            if region.substituted {
                self.drop_substituted_leaves(region.range);
                continue;
            }
            self.unmap_demand_pages(region.range);
        }
        self.swap.discard(self, released.swapped);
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
                .map(|entry| VirtRange::new(entry.addr, PAGE)),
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

    fn protect(&self, virt: VirtRange, flags: PageFlags) -> Result<(), AddressSpaceError> {
        validate_range(virt)?;
        let mut state = self.state.lock();
        self.protect_locked(&mut state.reservations, virt, flags)
    }

    fn allocate_run(
        &self,
        bytes: usize,
        placement: DmaPlacement,
    ) -> Result<PhysicalRange, AddressSpaceError> {
        if bytes == 0 {
            return Err(AddressSpaceError::EmptyRange);
        }
        if !bytes.is_multiple_of(PAGE) {
            return Err(AddressSpaceError::Misaligned);
        }
        let align = usize::try_from(placement.align)
            .ok()
            .filter(|align| align.is_power_of_two() && *align >= PAGE)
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
            .filter(|align| align.is_power_of_two() && *align >= PAGE)
            .ok_or(AddressSpaceError::Misaligned)?;
        let bytes = usize::try_from(run.bytes).map_err(|_| AddressSpaceError::Misaligned)?;
        let start = usize::try_from(run.start).map_err(|_| AddressSpaceError::Misaligned)?;
        if bytes == 0 || !bytes.is_multiple_of(PAGE) || !start.is_multiple_of(align) {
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
            || !(physical.start as usize).is_multiple_of(PAGE)
        {
            return Err(AddressSpaceError::Misaligned);
        }
        let pte_flags = self.page_flags_to_pte(flags)?;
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
        let mut page_flags = Vec::with_capacity(virt.byte_len / PAGE);
        for region in &regions {
            let pte_flags = self.page_flags_to_pte(region.flags)?;
            page_flags.extend(core::iter::repeat_n(
                pte_flags,
                region.range.byte_len / PAGE,
            ));
        }
        let leaves = self.present_leaf_ptrs(virt)?;
        let mut fresh = Vec::with_capacity(leaves.len());
        for _ in &leaves {
            match self.machine.allocate_frame() {
                Ok(phys) if phys_fits_descriptor(phys) => fresh.push(phys),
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
        // Break before make, as in `substitute_leaves`.
        for &leaf in &leaves {
            // SAFETY: as in `substitute_leaves`.
            unsafe { &*leaf }.store(0, Ordering::Release);
        }
        self.machine
            .flush_tlb_pages(virt.start.raw(), virt.byte_len / PAGE);
        for ((leaf, phys), pte_flags) in leaves.into_iter().zip(fresh).zip(page_flags) {
            let new_entry = (phys as u64) | pte_flags | PAGE_DESCRIPTOR | AF | SH_INNER;
            // SAFETY: as in `substitute_leaves`.
            unsafe { &*leaf }.store(new_entry, Ordering::Release);
        }
        self.machine.barrier_after_descriptor_write();
        state.reservations.record_restore(virt)
    }

    fn withdraw(&self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        validate_range(virt)?;
        let mut state = self.state.lock();
        state.reservations.substituted_regions(virt)?;
        self.drop_substituted_leaves(virt);
        state.reservations.record_withdraw(virt)
    }

    fn prepare_demand_commit(
        &self,
        virt: VirtRange,
        flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        validate_range(virt)?;
        let _ = self.page_flags_to_pte(flags)?;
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
        let pte_flags = self.page_flags_to_pte(flags)?;
        let virt = addr.raw();
        if !(USER_VA_BASE..USER_VA_END).contains(&virt) {
            return Err(AddressSpaceError::NotDemandCommit);
        }
        let entry_ptr = self
            .leaf_ptr(virt)
            .ok_or(AddressSpaceError::NotDemandCommit)?;
        let phys = self
            .machine
            .physical_address(frame)
            .ok_or(AddressSpaceError::Misaligned)?;
        if !phys_fits_descriptor(phys) {
            return Err(AddressSpaceError::Misaligned);
        }
        // SAFETY: the walk above ran through live tables, and the leaf belongs
        // to a prepared demand-commit region that only its fiber faults on.
        let descriptor = unsafe { &*entry_ptr };
        let new_descriptor = (phys as u64) | pte_flags | PAGE_DESCRIPTOR | AF | SH_INNER;
        if descriptor
            .compare_exchange(0, new_descriptor, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(AddressSpaceError::Overlap);
        }
        self.machine.barrier_after_descriptor_write();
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
        let virt = addr.raw() & !(PAGE - 1);
        match self.translate_4k(virt) {
            Some(entry) => {
                let phys = (entry & PT_ADDR_MASK) as usize;
                Translation::Committed {
                    frame: PhysFrame::from_phys_addr(phys),
                    flags: committed.flags,
                }
            }
            None => Translation::Reserved,
        }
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

    fn relocate(&self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        validate_range(virt)?;
        let state = self.state.lock();
        state.reservations.ensure_committed(virt)?;
        state.reservations.ensure_unsubstituted(virt)?;

        let pages = self.build_relocation_plan(virt)?;
        for (index, page) in pages.iter().enumerate() {
            let new_entry = (page.new_phys as u64) | (page.old_entry & !PT_ADDR_MASK);
            if let Err(error) = self.replace_4k(page.virt, new_entry) {
                self.rollback_relocation(&pages, index);
                return Err(error);
            }
        }

        for page in &pages {
            self.dealloc_user_frame(page.old_entry);
        }
        Ok(())
    }

    fn create_cow_image(&self, data: &[u8]) -> Result<CowImageId, AddressSpaceError> {
        if data.is_empty() {
            return Err(AddressSpaceError::EmptyRange);
        }
        if !data.len().is_multiple_of(PAGE) {
            return Err(AddressSpaceError::Misaligned);
        }
        let page_count = data.len() / PAGE;
        let mut frames: Vec<PhysFrame> = Vec::with_capacity(page_count);
        for chunk in data.as_chunks::<PAGE>().0 {
            let phys = match self.machine.allocate_frame_uninit() {
                Ok(phys) => phys,
                Err(error) => {
                    for frame in frames {
                        self.machine.free_frame(frame.phys_addr());
                    }
                    return Err(error);
                }
            };
            if !phys_fits_descriptor(phys) {
                self.machine.free_frame(phys);
                for frame in frames {
                    self.machine.free_frame(frame.phys_addr());
                }
                return Err(AddressSpaceError::Misaligned);
            }
            let dst = self.machine.frame_pointer(phys);
            // SAFETY: `dst` is a freshly allocated exclusive `PAGE`-byte frame
            // disjoint from `chunk`.
            unsafe {
                ptr::copy_nonoverlapping(chunk.as_ptr(), dst, PAGE);
            }
            frames.push(PhysFrame::from_phys_addr(phys));
        }
        self.machine.barrier_before_descriptor_write();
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
        let pte_flags = self.page_flags_to_pte(flags)?;
        let cow_pte_flags = (pte_flags & !AP_MASK) | AP_KERNEL_RO | COW_BIT;

        let mut state = self.state.lock();
        let page_count = {
            let frames = state.cow_images.frames_if_live(image)?;
            if frames.len() * PAGE != virt.byte_len {
                return Err(AddressSpaceError::CowImageLengthMismatch);
            }
            frames.len()
        };
        state.reservations.precheck_cow_map(virt)?;

        for block in virt.block_starts(LEAF_TABLE_SPAN) {
            self.ensure_leaf_table(block.raw())?;
        }
        let mut leaves = Vec::with_capacity(page_count);
        let mut old_private = Vec::new();
        let mut had_valid = false;
        for offset in (0..virt.byte_len).step_by(PAGE) {
            let leaf = self
                .leaf_ptr(virt.start.raw() + offset)
                .expect("leaf table was just ensured");
            // SAFETY: `leaf` is an aligned `AtomicU64` level-3 descriptor in a
            // live table and `state` is held.
            let old = unsafe { &*leaf }.swap(0, Ordering::AcqRel);
            if old & VALID != 0 {
                had_valid = true;
                if old & COW_BIT == 0 {
                    old_private.push(old);
                }
            }
            leaves.push(leaf);
        }
        if had_valid {
            self.machine.flush_tlb_pages(virt.start.raw(), page_count);
        }
        let frames = state
            .cow_images
            .frames_if_live(image)
            .expect("image stayed live under the reservation lock");
        for (leaf, frame) in leaves.into_iter().zip(frames.iter().copied()) {
            let descriptor =
                (frame.phys_addr() as u64) | cow_pte_flags | PAGE_DESCRIPTOR | AF | SH_INNER;
            // SAFETY: `leaf` is invalid and `state` is held.
            unsafe { &*leaf }.store(descriptor, Ordering::Release);
        }
        self.machine.barrier_after_descriptor_write();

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

        for entry in old_private {
            self.dealloc_user_frame(entry);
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
        let Some(leaf) = self.leaf_ptr(page_va.raw()) else {
            return Ok(false);
        };
        // SAFETY: `leaf_ptr` walked live tables and `state` is held.
        let descriptor = unsafe { &*leaf };
        let old = descriptor.load(Ordering::Acquire);
        if old & VALID == 0 {
            return Ok(false);
        }
        if old & COW_BIT == 0 {
            if old & AP_MASK == AP_KERNEL_RW {
                self.machine.flush_tlb_pages(page_va.raw(), 1);
                return Ok(true);
            }
            return Ok(false);
        }
        if region.cow_image.is_none() {
            return Ok(false);
        }

        // Validate permissions before allocating the private frame so an error
        // cannot leak `dst_phys`.
        let pte_flags = self.page_flags_to_pte(region.flags)?;
        let src_phys = (old & PT_ADDR_MASK) as usize;
        let dst_phys = self.machine.allocate_frame_beside(src_phys)?;
        if !phys_fits_descriptor(dst_phys) {
            self.machine.free_frame(dst_phys);
            return Err(AddressSpaceError::Misaligned);
        }
        let src_ptr = self.machine.frame_pointer(src_phys).cast_const();
        let dst_ptr = self.machine.frame_pointer(dst_phys);
        // SAFETY: `src_phys` is a live shared image frame kept alive under
        // `state`, and `dst_phys` is a freshly allocated exclusive frame.
        unsafe {
            ptr::copy_nonoverlapping(src_ptr, dst_ptr, PAGE);
        }
        if region.flags.contains(PageFlags::EXECUTE) {
            self.machine
                .make_instructions_coherent(dst_ptr.cast_const(), PAGE);
        }
        self.machine.barrier_before_descriptor_write();
        // Break before make: invalidate old shared leaf, flush TLB, then
        // install the private writable descriptor.
        descriptor.store(0, Ordering::Release);
        self.machine.flush_tlb_pages(page_va.raw(), 1);
        let new_descriptor = (dst_phys as u64) | pte_flags | PAGE_DESCRIPTOR | AF | SH_INNER;
        descriptor.store(new_descriptor, Ordering::Release);
        self.machine.barrier_after_descriptor_write();

        let image = state.reservations.record_cow_break(page_va)?;
        let retired = state.cow_images.release_mapped_pages(&[(image, 1)]);
        drop(state);
        self.free_cow_batches(retired);
        Ok(true)
    }
}
