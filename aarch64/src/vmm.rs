//! ARMv8-A user virtual address space hanging off the live TTBR1.
//!
//! Limine sets up a higher-half direct map (HHDM) and a kernel image
//! mapping; the kernel runs in TTBR1's upper half. The MMU is already
//! enabled when control reaches Rust code, so this AS impl mutates
//! the live page tables rather than installing fresh ones.
//!
//! Reservations live in `[USER_VA_BASE..USER_VA_END)`, a clean 32 TiB
//! window inside TTBR1 well clear of HHDM and the kernel image so
//! address values are unambiguous in fault traces. Page-table
//! intermediate frames are allocated through the kernel global
//! allocator (`alloc_zeroed`); each frame is one 4 KiB physical
//! page reachable through HHDM at virtual address
//! `physical_memory_offset + phys`.
//!
//! TLB invalidation uses the inner-shareable VAALE1IS instruction so
//! every CPU running in the same inner-shareable domain sees the
//! update without an explicit IPI. AArch64's broadcast TLB
//! invalidation is the architectural equivalent of the x86 IPI
//! shootdown protocol.
//!
//! Concurrency contract: every page-table mutation (leaf writes,
//! intermediate-table allocation in `ensure_table`, unmap, protect,
//! relocation) runs while holding the `state` mutex, so two
//! processors can never race an invalid table slot and orphan each
//! other's freshly mapped leaves. Reads (`translate_4k`) stay
//! lock-free: table frames are never freed while the address space
//! lives, and 64-bit descriptor reads are single-copy atomic.
//!
//! The one lock-free write is the access-flag setter that resolves an
//! access-flag fault in trap context ([`Aarch64UserAddressSpace::set_access_flag`]).
//! It is a compare-exchange against the descriptor it read, so a
//! descriptor that a locked writer replaced in the meantime (swap-out
//! turning it into a swap entry) is never written over.

extern crate alloc;

use alloc::alloc::{Layout, alloc_zeroed};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::arch::asm;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicU64, Ordering};

use helios_hal::boot::{BootMemoryKind, BootMemoryMap};
use helios_hal::device::{DeviceRegion, DeviceRegionAttributes, DmaPlacement, MemoryKind};
use helios_hal::iommu::PhysicalRange;
use helios_hal::pmm::PhysFrame;
use helios_hal::tagging::{AllocationTags, TaggedView};
use helios_hal::vmm::{
    AddressSpace, AddressSpaceError, CowImageId, DetachedPage, PageAge, PageFlags, PutBackError,
    SwapToken, Translation, VirtAddr, VirtRange,
};
use helios_kernel::runtime_memory::{self, RuntimeMemoryHooks};
use helios_kernel::{
    AllocationTagHooks, CowImageTable, FiberStackVmHooks, InstalledAddressSpace, MemoryOwner,
    ReservationLookup, ReservationTracker, ResidencyVmHooks, SwapLeafFormat, SwapSpace,
    SwapVmHooks, VaCursor, WriteFaultAction, allocate_user_frame_uninit_on,
    allocate_user_frame_uninit_on_node, allocate_user_run_zeroed_on, current_user_memory_owner,
    deallocate_user_frame_on, deallocate_user_run_on, install_fiber_stack_hooks,
    install_residency_hooks, ranges_outside, residency_vm_hooks, swap_vm_hooks, user_frame_node,
    validate_range,
};
use spin::{Mutex, Once};

const PAGE: usize = 4096;
/// Bytes one level-3 table maps: 512 four-kilobyte pages.
const LEAF_TABLE_SPAN: usize = PAGE * 512;
// Release AArch64/HVF `quickjs-loop` evidence: after Wasmtime stopped asking
// the custom VM to scan full static reservations, batching page-table barriers
// moved the profiled median from 46 ms to 45 ms and reduced Store teardown from
// 54.3 ms to 52.6 ms over five runs. Keep frame release after the batched TLB
// flush so stale translations cannot observe recycled frames.
const TLB_DECOMMIT_BATCH_PAGES: usize = 128;

const VALID: u64 = 1 << 0;
const PAGE_DESCRIPTOR: u64 = 0b11;
const TABLE_DESCRIPTOR: u64 = 0b11;
const AF: u64 = 1 << 10;
const SH_INNER: u64 = 0b11 << 8;
const ATTR_NORMAL: u64 = 0; // MAIR index 0: outer/inner write-back cacheable.
/// The MAIR attribute index field of a leaf descriptor, AttrIndx[2:0].
const ATTR_INDEX_MASK: u64 = 0b111 << crate::PAGE_ATTR_INDEX_SHIFT;
const GP: u64 = 1 << 50;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;
const PT_ADDR_MASK: u64 = 0x0000_ffff_ffff_f000;

const AP_KERNEL_RW: u64 = 0b00 << 6;
const AP_KERNEL_RO: u64 = 0b10 << 6;
const AP_MASK: u64 = 0b11 << 6;
/// Software-defined bit 55 marking a valid read-only copy-on-write leaf
/// backed by a shared image frame in `cow_images`.
const COW_BIT: u64 = 1 << 55;
/// Software-defined bit 56 marking an invalid (`VALID == 0`, `SWAP_MARKER == 0`)
/// demand-zero leaf whose zeroed frame is materialized lock-free on first
/// access.
const DEMAND_ZERO_BIT: u64 = 1 << 56;

/// Layout of the descriptor that replaces a swapped-out page.
///
/// Bit 0 clear makes the descriptor invalid, so the MMU ignores every
/// other bit and the whole 64 bits are ours. Bit 1 marks the entry as
/// ours specifically, which keeps an all-zero descriptor meaning
/// "nothing was ever mapped here"; the token sits above it. The page
/// table is therefore the swap map, and the fault path reads it without
/// taking any lock.
const SWAP_MARKER: u64 = 1 << 1;
const SWAP_TOKEN_SHIFT: u32 = 2;

const fn demand_zero_descriptor(pte_flags: u64) -> u64 {
    DEMAND_ZERO_BIT | (pte_flags & !PAGE_DESCRIPTOR)
}

const fn is_demand_zero_descriptor(entry: u64) -> bool {
    entry & VALID == 0 && entry & SWAP_MARKER == 0 && entry & DEMAND_ZERO_BIT != 0
}

const fn swap_descriptor(token: SwapToken) -> u64 {
    SWAP_MARKER | ((token.raw() as u64) << SWAP_TOKEN_SHIFT)
}

fn swap_descriptor_token(entry: u64) -> Option<SwapToken> {
    if entry & VALID != 0 || entry & SWAP_MARKER == 0 {
        return None;
    }
    SwapToken::new((entry >> SWAP_TOKEN_SHIFT) as u32)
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
};

const USER_VA_BASE: usize = 0xFFFF_C000_0000_0000;
const USER_VA_END: usize = 0xFFFF_E000_0000_0000;
/// Second linear map of usable physical memory, carrying `MAIR_NORMAL_TAGGED`
/// so tagged seams (`OffsetDmaPool`) reach the same physical bytes through a
/// tag-capable mapping without changing HHDM attributes.
const TAGGED_HHDM_BASE: usize = 0xFFFF_E000_0000_0000;
const TAGGED_HHDM_SPAN_LIMIT: usize = 0x0000_1000_0000_0000;
const BLOCK_2M: usize = 2 * 1024 * 1024;
const BLOCK_DESCRIPTOR: u64 = 0b01;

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

/// Per-platform aarch64 user address space.
pub struct Aarch64UserAddressSpace {
    physical_memory_offset: usize,
    va_cursor: VaCursor,
    state: Mutex<AddressSpaceState>,
    /// Everything about swapping a page that is not this backend's
    /// descriptor encoding or TLB work: the order of a swap-out, the
    /// frame, the bookkeeping rollback, the orphan queue and the ageing
    /// walk. This backend supplies the leaf through [`SwapLeafFormat`].
    ///
    /// Lock order is `state` then the space's own `orphans`; the drain
    /// takes only `orphans`.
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

impl Aarch64UserAddressSpace {
    pub fn new(physical_memory_offset: usize) -> Self {
        Self {
            physical_memory_offset,
            va_cursor: VaCursor::new(USER_VA_BASE, USER_VA_END),
            state: Mutex::new(AddressSpaceState::new()),
            swap: SwapSpace::new(),
        }
    }

    fn free_cow_batches(&self, batches: Vec<Box<[PhysFrame]>>) {
        for frames in batches {
            for frame in frames.iter() {
                self.dealloc_user_phys(frame.phys_addr());
            }
        }
    }

    /// Lock-free classification of a write permission fault on a user
    /// virtual address, safe from synchronous exception context.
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
    ///
    /// Detects the SMP race where another processor reinstated a swapped-out
    /// page (`put_back_page` or `swap_in_page`) between a hardware translation
    /// fault and the software swap-token read.
    pub fn is_page_present(&self, addr: VirtAddr) -> bool {
        let virt = addr.page_floor().raw();
        if !(USER_VA_BASE..USER_VA_END).contains(&virt) {
            return false;
        }
        self.leaf_entry(virt)
            .is_some_and(|entry| entry & VALID != 0)
    }

    /// Where `frame` appears in the kernel's own map.
    ///
    /// This backend maps every byte of physical memory at
    /// `physical_memory_offset`, and the pinned runs
    /// `allocate_run` hands out come out of that map, so the alias
    /// is the offset applied again.
    pub fn kernel_alias(&self, frame: PhysFrame) -> VirtAddr {
        VirtAddr::new(
            frame
                .phys_addr()
                .checked_add(self.physical_memory_offset)
                .expect("a physical frame plus the kernel's map offset fits the address space"),
        )
    }

    /// Reads one table descriptor at `index` and returns the HHDM pointer to
    /// the child table if the descriptor is a valid table entry.
    ///
    /// # Safety
    ///
    /// `table` must point to a live, 4 KiB-aligned page-table frame whose
    /// entries remain valid to read for the lifetime of `&self`.
    unsafe fn child_table(&self, table: *mut u64, index: usize) -> Option<*mut u64> {
        // SAFETY: the caller guarantees `table` is a live 512-entry page-table
        // frame, and `index` is masked to `0..512`.
        let slot = unsafe { table.add(index & 0x1ff) };
        // SAFETY: `slot` points to an aligned 64-bit descriptor within `table`,
        // which is never freed while the address space lives.
        let entry = unsafe { slot.read_volatile() };
        if entry & 0b11 != TABLE_DESCRIPTOR {
            return None;
        }
        Some(((entry & PT_ADDR_MASK) as usize + self.physical_memory_offset) as *mut u64)
    }

    /// Reads the level-3 descriptor for `virt` whether or not it is
    /// valid, which is what tells a swap entry apart from an unmapped
    /// page. Lock-free: table frames are never freed while the address
    /// space lives and a 64-bit descriptor read is single-copy atomic.
    fn leaf_entry(&self, virt: usize) -> Option<u64> {
        let entry_ptr = self.leaf_ptr(virt)?;
        // SAFETY: `leaf_ptr` walked live tables, which are never freed while
        // the address space lives, to an aligned level-3 descriptor.
        let entry = unsafe { entry_ptr.read_volatile() };
        Some(entry)
    }

    fn leaf_ptr(&self, virt: usize) -> Option<*mut u64> {
        let l0 = self.root();
        // SAFETY: `TTBR1_EL1` points to the live root L0 table frame in HHDM.
        let l1 = unsafe { self.child_table(l0, virt >> 39) }?;
        // SAFETY: `l1` came from a valid L0 table descriptor in HHDM.
        let l2 = unsafe { self.child_table(l1, virt >> 30) }?;
        // SAFETY: `l2` came from a valid L1 table descriptor in HHDM.
        let l3 = unsafe { self.child_table(l2, virt >> 21) }?;
        // SAFETY: `l3` came from a valid L2 table descriptor in HHDM and the
        // level-3 index is masked to `0..512`.
        let slot = unsafe { l3.add((virt >> 12) & 0x1ff) };
        Some(slot)
    }

    /// Resolves an access-flag fault by setting the bit the aging pass
    /// cleared. Returns `false` when the address is not a present page
    /// any more, in which case the fault belongs to someone else.
    ///
    /// This machine may not update the access flag in hardware, so the
    /// ageing pass clears it to arm a fault: the next touch traps here,
    /// the bit is set and the instruction is retried. That is what makes
    /// a page read as `Hot` on the next pass, and it costs one cheap trap
    /// per page the ageing touched.
    ///
    /// Runs in trap context with no lock, so it races every writer of the
    /// descriptor: swap-out replacing it with a swap entry, `protect`,
    /// `decommit`. The bit is set with a compare-exchange against the
    /// descriptor that was read, and a descriptor that changed is read
    /// again rather than written over: a plain store of the old value with
    /// the bit set would resurrect a mapping to a frame that was already
    /// returned to the pool.
    pub fn set_access_flag(&self, addr: VirtAddr) -> bool {
        let virt = addr.page_floor().raw();
        let Some(entry_ptr) = self.leaf_ptr(virt) else {
            return false;
        };
        // SAFETY: `leaf_ptr` walked live tables, which are never freed
        // while the address space lives, to an aligned descriptor.
        let descriptor = unsafe { AtomicU64::from_ptr(entry_ptr) };
        let mut entry = descriptor.load(Ordering::Acquire);
        loop {
            if entry & VALID == 0 {
                return false;
            }
            if entry & AF != 0 {
                // Another processor faulting on the same page set it
                // first: the instruction can be retried.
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
        // SAFETY: barriers and an inner-shareable TLB invalidation for the
        // page whose access flag was just updated.
        unsafe {
            flush_tlb_pages(virt, 1);
        }
        true
    }

    fn carve_reservation(&self, byte_len: usize) -> Option<VirtRange> {
        self.state
            .lock()
            .reservations
            .reuse_free_range(byte_len)
            .or_else(|| self.va_cursor.carve(byte_len))
    }

    fn root(&self) -> *mut u64 {
        let ttbr1 = read_ttbr1_el1();
        (ttbr1 + self.physical_memory_offset) as *mut u64
    }

    fn ensure_table(&self, parent: *mut u64, index: usize) -> *mut u64 {
        // SAFETY: `parent` is a live 512-entry page-table frame in HHDM and
        // `index` is masked to `0..512` by callers.
        let entry_ptr = unsafe { parent.add(index) };
        // SAFETY: `entry_ptr` points to an aligned 64-bit descriptor in
        // `parent`, and the caller holds `self.state`.
        let entry = unsafe { entry_ptr.read_volatile() };
        if entry & 0b11 == TABLE_DESCRIPTOR {
            let phys = (entry & PT_ADDR_MASK) as usize;
            return (phys + self.physical_memory_offset) as *mut u64;
        }
        if entry & VALID != 0 {
            panic!("Aarch64 user-VA L? index {index:#x} collides with a non-table descriptor");
        }
        let layout = Layout::from_size_align(PAGE, PAGE).expect("PT layout");
        // SAFETY: `layout` has non-zero 4 KiB size and alignment.
        let raw = unsafe { alloc_zeroed(layout) };
        let raw = NonNull::new(raw).expect("PT alloc");
        let virt = raw.as_ptr() as usize;
        let phys = virt - self.physical_memory_offset;
        let new_descriptor = (phys as u64) | TABLE_DESCRIPTOR;
        // SAFETY: `entry_ptr` is an aligned, previously invalid slot in
        // `parent`, `new_descriptor` references a zeroed 4 KiB table frame,
        // and the caller holds `self.state`.
        unsafe {
            entry_ptr.write_volatile(new_descriptor);
        }
        // SAFETY: orders the new table descriptor before any later walk.
        unsafe {
            asm!("dsb ishst", options(nostack, preserves_flags));
        }
        virt as *mut u64
    }

    /// Builds every table level above the leaf for `virt`, leaving the
    /// leaf entry itself absent. The caller holds the reservation lock,
    /// which is what makes `ensure_table`'s heap allocation safe here
    /// and impossible in fault context.
    fn ensure_leaf_table(&self, virt: usize) {
        let l0 = self.root();
        let l1 = self.ensure_table(l0, (virt >> 39) & 0x1ff);
        let l2 = self.ensure_table(l1, (virt >> 30) & 0x1ff);
        let _ = self.ensure_table(l2, (virt >> 21) & 0x1ff);
    }

    /// Unmaps every page of `virt` a demand commit mapped, leaving the
    /// pages nothing ever faulted on alone.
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

    /// Maps every usable physical memory region from `handoff` into
    /// `[TAGGED_HHDM_BASE..)` with [`crate::tagging::PAGE_ATTR_NORMAL_TAGGED_INDEX`],
    /// using 2 MiB blocks for aligned interior spans and 4 KiB pages for
    /// unaligned edges.
    fn build_tagged_view(&self, handoff: &crate::LimineBootHandoff) -> TaggedView {
        let _guard = self.state.lock();
        let attr = (crate::tagging::PAGE_ATTR_NORMAL_TAGGED_INDEX << crate::PAGE_ATTR_INDEX_SHIFT)
            | AP_KERNEL_RW
            | SH_INNER
            | AF
            | PXN
            | UXN;
        let l0 = self.root();
        let mut max_end = 0usize;
        for region in handoff.memory_map.regions() {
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
                    let l1 = self.ensure_table(l0, (virt >> 39) & 0x1ff);
                    let l2 = self.ensure_table(l1, (virt >> 30) & 0x1ff);
                    let l2_index = (virt >> 21) & 0x1ff;
                    // SAFETY: `l2` is a live kernel table frame and we hold `self.state`.
                    let entry_ptr = unsafe { l2.add(l2_index) };
                    // SAFETY: `entry_ptr` points to an aligned 64-bit descriptor in `l2` and `self.state` is held.
                    let existing = unsafe { entry_ptr.read_volatile() };
                    assert!(
                        existing & VALID == 0,
                        "AArch64 tagged view 2 MiB block at {virt:#x} collided with {existing:#x}"
                    );
                    // SAFETY: publishes a valid 2 MiB block descriptor before `dsb ishst; isb`.
                    unsafe {
                        entry_ptr.write_volatile((phys as u64) | attr | BLOCK_DESCRIPTOR);
                    }
                    phys += BLOCK_2M;
                } else {
                    let l1 = self.ensure_table(l0, (virt >> 39) & 0x1ff);
                    let l2 = self.ensure_table(l1, (virt >> 30) & 0x1ff);
                    let l3 = self.ensure_table(l2, (virt >> 21) & 0x1ff);
                    let l3_index = (virt >> 12) & 0x1ff;
                    // SAFETY: `l3` is a live kernel table frame and we hold `self.state`.
                    let entry_ptr = unsafe { l3.add(l3_index) };
                    // SAFETY: `entry_ptr` points to an aligned 64-bit descriptor in `l3` and `self.state` is held.
                    let existing = unsafe { entry_ptr.read_volatile() };
                    assert!(
                        existing & VALID == 0,
                        "AArch64 tagged view 4 KiB page at {virt:#x} collided with {existing:#x}"
                    );
                    // SAFETY: publishes a valid 4 KiB page descriptor before `dsb ishst; isb`.
                    unsafe {
                        entry_ptr.write_volatile((phys as u64) | attr | PAGE_DESCRIPTOR);
                    }
                    phys += PAGE;
                }
            }
        }
        // SAFETY: orders all new valid descriptors before any subsequent walk;
        // every modified entry transitioned from invalid to valid, so no TLBI
        // is required.
        unsafe {
            asm!("dsb ishst", "isb", options(nostack, preserves_flags));
        }
        TaggedView::new(
            self.physical_memory_offset,
            TAGGED_HHDM_BASE,
            max_end,
            crate::cache_writeback_granule_bytes(),
        )
    }

    /// Maps `physical_base..physical_base + size` as Device-nGnRnE 2 MiB
    /// blocks in the higher-half direct map using heap-allocated page tables,
    /// returning the virtual address of `physical_base`.
    ///
    /// Used for PCI ECAM and BAR windows whose addresses sit outside the
    /// early static MMIO table pool.
    fn map_device_mmio(&self, physical_base: usize, size: usize) -> usize {
        assert!(size != 0, "AArch64 device MMIO range has zero size");
        let end = physical_base.checked_add(size).unwrap_or_else(|| {
            panic!("AArch64 device MMIO range overflow at {physical_base:#x}+{size:#x}")
        });
        let _state = self.state.lock();
        let l0 = self.root();
        let device_attr = crate::PAGE_ATTR_DEVICE_INDEX << crate::PAGE_ATTR_INDEX_SHIFT;
        let attr = device_attr | AF | PXN | UXN;
        let mut mapped_any = false;
        let mut block = physical_base & !(BLOCK_2M - 1);
        while block < end {
            let virt = block
                .checked_add(self.physical_memory_offset)
                .unwrap_or_else(|| {
                    panic!("AArch64 device MMIO HHDM address overflow at {block:#x}")
                });
            assert!(
                virt < USER_VA_BASE,
                "AArch64 device MMIO {block:#x} mapped at {virt:#x} collides with user VA window"
            );
            let l1 = self.ensure_table(l0, (virt >> 39) & 0x1ff);
            let l2 = self.ensure_table(l1, (virt >> 30) & 0x1ff);
            let l2_index = (virt >> 21) & 0x1ff;
            // SAFETY: `l2` is a live 512-entry level-2 table frame in HHDM
            // and `l2_index` is masked to `0..512`.
            let slot = unsafe { l2.add(l2_index) };
            // SAFETY: `slot` points to an aligned 64-bit descriptor in `l2`
            // and `self.state` is held.
            let existing = unsafe { slot.read_volatile() };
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
                // SAFETY: `slot` is an invalid level-2 slot in `l2`, `self.state`
                // is held, and `dsb ishst; isb` orders the store before use.
                unsafe {
                    slot.write_volatile((block as u64) | attr | BLOCK_DESCRIPTOR);
                }
                mapped_any = true;
            }
            block = block.checked_add(BLOCK_2M).unwrap_or_else(|| {
                panic!("AArch64 device MMIO block iteration overflow at {block:#x}")
            });
        }
        if mapped_any {
            // SAFETY: orders all newly installed valid block descriptors
            // before any subsequent MMIO access; every modified slot went
            // from invalid to valid so no TLBI is required.
            unsafe {
                asm!("dsb ishst", "isb", options(nostack, preserves_flags));
            }
        }
        physical_base
            .checked_add(self.physical_memory_offset)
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
        let l0 = self.root();
        let l0_index = (virt >> 39) & 0x1ff;
        let l1 = self.ensure_table(l0, l0_index);
        let l1_index = (virt >> 30) & 0x1ff;
        let l2 = self.ensure_table(l1, l1_index);
        let l2_index = (virt >> 21) & 0x1ff;
        let l3 = self.ensure_table(l2, l2_index);
        let l3_index = (virt >> 12) & 0x1ff;
        // SAFETY: `l3` is a live 512-entry level-3 table frame in HHDM and
        // `l3_index` is masked to `0..512`.
        let entry_ptr = unsafe { l3.add(l3_index) };
        // SAFETY: `entry_ptr` points to an aligned 64-bit descriptor in `l3`
        // and the caller holds `self.state`.
        let descriptor = unsafe { AtomicU64::from_ptr(entry_ptr) };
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
        let l0 = self.root();
        let start = virt.start.raw();
        let end = start + virt.byte_len;
        let mut cursor = start;
        let mut marked_pages = 0usize;

        while cursor < end {
            let block_start = cursor & !(LEAF_TABLE_SPAN - 1);
            let block_end = block_start.saturating_add(LEAF_TABLE_SPAN).min(end);
            let l1 = self.ensure_table(l0, (cursor >> 39) & 0x1ff);
            let l2 = self.ensure_table(l1, (cursor >> 30) & 0x1ff);
            let l3 = self.ensure_table(l2, (cursor >> 21) & 0x1ff);
            let first_slot = (cursor - block_start) / PAGE;
            let page_count = (block_end - cursor) / PAGE;
            for offset in 0..page_count {
                // SAFETY: `l3` is a live 512-entry level-3 table frame in HHDM
                // and `first_slot + offset < 512`.
                let entry_ptr = unsafe { l3.add(first_slot + offset) };
                // SAFETY: `entry_ptr` is an aligned 64-bit descriptor under `state`.
                let descriptor = unsafe { AtomicU64::from_ptr(entry_ptr) };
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
        // address space lives to an aligned 64-bit descriptor.
        let descriptor = unsafe { AtomicU64::from_ptr(entry_ptr) };
        let mut raw = descriptor.load(Ordering::Acquire);
        if !is_demand_zero_descriptor(raw) {
            return Ok(false);
        }
        if (is_write && raw & AP_MASK != AP_KERNEL_RW) || (is_exec && raw & PXN != 0) {
            return Ok(false);
        }

        let phys = self.alloc_user_frame()?;
        let mut icache_synced = false;
        if raw & PXN == 0 {
            crate::make_instructions_coherent(self.hhdm_ptr(phys), PAGE);
            icache_synced = true;
        }
        // SAFETY: orders the zeroed frame bytes before publishing the valid descriptor.
        unsafe {
            asm!("dmb ishst", options(nostack, preserves_flags));
        }

        loop {
            let pte_flags = raw & !DEMAND_ZERO_BIT;
            let valid = (phys as u64) | pte_flags | PAGE_DESCRIPTOR | AF | SH_INNER;
            match descriptor.compare_exchange(raw, valid, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    // SAFETY: orders the valid descriptor before retrying the
                    // faulting instruction; invalid descriptors are never cached
                    // in ARMv8-A TLBs so no TLBI is needed.
                    unsafe {
                        asm!("dsb ishst", "isb", options(nostack, preserves_flags));
                    }
                    return Ok(true);
                }
                Err(observed) => {
                    if is_demand_zero_descriptor(observed) {
                        if (is_write && observed & AP_MASK != AP_KERNEL_RW)
                            || (is_exec && observed & PXN != 0)
                        {
                            self.dealloc_user_phys(phys);
                            return Ok(false);
                        }
                        if observed & PXN == 0 && !icache_synced {
                            crate::make_instructions_coherent(self.hhdm_ptr(phys), PAGE);
                            icache_synced = true;
                            // SAFETY: orders icache maintenance before descriptor publish.
                            unsafe {
                                asm!("dmb ishst", options(nostack, preserves_flags));
                            }
                        }
                        raw = observed;
                        continue;
                    }
                    self.dealloc_user_phys(phys);
                    if observed & VALID != 0 {
                        // SAFETY: synchronizes with the valid descriptor published
                        // concurrently by another processor.
                        unsafe {
                            flush_tlb_pages(page_va.raw(), 1);
                        }
                        return Ok(true);
                    }
                    return Ok(false);
                }
            }
        }
    }

    fn unmap_4k_no_flush(&self, virt: usize) -> Result<UnmapLeaf, AddressSpaceError> {
        let entry_ptr = self.leaf_ptr(virt).ok_or(AddressSpaceError::NotCommitted)?;
        // SAFETY: `leaf_ptr` walked live tables to an aligned level-3
        // descriptor, and the caller holds `self.state`.
        let descriptor = unsafe { AtomicU64::from_ptr(entry_ptr) };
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
    ///
    /// A swap leaf carries only its token: the page's flags live in the
    /// reservation tracker's swap entry, which a protect updates, and
    /// swap-in maps the page with them. The leaf stays as it is.
    fn protect_4k_no_flush(
        &self,
        virt: usize,
        flags: u64,
    ) -> Result<ProtectLeaf, AddressSpaceError> {
        let entry_ptr = self.leaf_ptr(virt).ok_or(AddressSpaceError::NotCommitted)?;
        // SAFETY: `leaf_ptr` walked live tables to an aligned level-3
        // descriptor, and the caller holds `self.state`.
        let descriptor = unsafe { AtomicU64::from_ptr(entry_ptr) };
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
            // The memory type is not a permission: a substituted device
            // region keeps the attribute index it was mapped with. A
            // copy-on-write leaf must remain hardware read-only until a store
            // breaks it.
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
        // SAFETY: `leaf_ptr` walked live tables to an aligned level-3
        // descriptor, and the caller holds `self.state`.
        let old_entry = unsafe { entry_ptr.read_volatile() };
        if old_entry & VALID == 0 {
            return Err(AddressSpaceError::NotCommitted);
        }
        // SAFETY: `entry_ptr` is a valid level-3 descriptor slot in a live
        // table and the caller holds `self.state` across the replacement.
        unsafe {
            entry_ptr.write_volatile(new_entry);
        }
        Ok(old_entry)
    }

    fn replace_4k(&self, virt: usize, new_entry: u64) -> Result<u64, AddressSpaceError> {
        let old_entry = self.replace_4k_no_flush(virt, new_entry)?;
        // SAFETY: orders the descriptor store before the TLB invalidation.
        unsafe {
            asm!("dsb ishst", options(nostack, preserves_flags));
        }
        // SAFETY: broadcasts TLB invalidation for `virt` after `dsb ishst`.
        unsafe {
            invalidate_tlb_one(virt);
        }
        // SAFETY: waits for inner-shareable TLB invalidation and synchronizes
        // instruction/context streams before returning.
        unsafe {
            asm!("dsb ish", "isb", options(nostack, preserves_flags));
        }
        Ok(old_entry)
    }

    fn alloc_user_frame(&self) -> Result<usize, AddressSpaceError> {
        let raw = allocate_user_frame_uninit_on(crate::current_processor_runtime().logical_id())
            .map_err(|_| AddressSpaceError::OutOfFrames)?;
        // SAFETY: `raw` came from the user-memory pool above which
        // produced a `PhysFrame::SIZE` aligned, exclusively owned
        // writable region. The aarch64 backend's `dc zva` helper
        // zeros the whole frame at cache-line granularity.
        unsafe {
            crate::aarch64_zero_memory(raw.as_ptr(), helios_hal::pmm::PhysFrame::SIZE);
        }
        let virt = raw.as_ptr() as usize;
        Ok(virt - self.physical_memory_offset)
    }

    /// A replacement for the frame at `old_phys`, from the node that
    /// frame is on: a relocation that moved the page to another node
    /// would undo its placement. Not zeroed, because the caller copies
    /// the whole page over it.
    fn alloc_relocation_frame(&self, old_phys: usize) -> Result<usize, AddressSpaceError> {
        let old = NonNull::new(self.hhdm_ptr(old_phys))
            .unwrap_or_else(|| panic!("Aarch64 relocation source has a null HHDM address"));
        let raw = allocate_user_frame_uninit_on_node(user_frame_node(old))
            .map_err(|_| AddressSpaceError::OutOfFrames)?;
        Ok(raw.as_ptr() as usize - self.physical_memory_offset)
    }

    fn hhdm_ptr(&self, phys: usize) -> *mut u8 {
        let virt = phys
            .checked_add(self.physical_memory_offset)
            .unwrap_or_else(|| panic!("Aarch64 user-frame HHDM address overflow"));
        virt as *mut u8
    }

    fn dealloc_user_phys(&self, phys: usize) {
        let ptr = NonNull::new(self.hhdm_ptr(phys))
            .unwrap_or_else(|| panic!("Aarch64 user-frame dealloc received null HHDM pointer"));
        deallocate_user_frame_on(crate::current_processor_runtime().logical_id(), ptr);
    }

    fn dealloc_user_frame(&self, entry: u64) {
        let phys = (entry & PT_ADDR_MASK) as usize;
        self.dealloc_user_phys(phys);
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
                    self.dealloc_user_phys(page.new_phys);
                }
                return Err(AddressSpaceError::NotCommitted);
            };
            if is_demand_zero_descriptor(old_entry) {
                continue;
            }
            if old_entry & VALID == 0 {
                for page in pages {
                    self.dealloc_user_phys(page.new_phys);
                }
                return Err(AddressSpaceError::NotCommitted);
            }
            if old_entry & COW_BIT != 0 {
                continue;
            }
            let old_phys = (old_entry & PT_ADDR_MASK) as usize;
            let new_phys = match self.alloc_relocation_frame(old_phys) {
                Ok(phys) => phys,
                Err(error) => {
                    for page in pages {
                        self.dealloc_user_phys(page.new_phys);
                    }
                    return Err(error);
                }
            };
            // SAFETY: `old_phys` is a live committed frame and `new_phys` is a
            // freshly allocated disjoint frame; both HHDM pointers are valid
            // and writable/readable for `PAGE` bytes.
            unsafe {
                ptr::copy_nonoverlapping(
                    self.hhdm_ptr(old_phys) as *const u8,
                    self.hhdm_ptr(new_phys),
                    PAGE,
                );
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
                        "Aarch64 AddressSpace::relocate rollback failed at {:#x}: {error}",
                        page.virt
                    )
                });
        }
        for page in pages {
            self.dealloc_user_phys(page.new_phys);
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
                    panic!("Aarch64 AddressSpace::commit rollback failed at {virt:#x}: {error}")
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

    /// Puts back the leaves the forward pass rewrote. `old_entries` holds
    /// one slot per page from `start`; swap leaves are untouched and
    /// demand-zero leaves are restored atomically.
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
                    let descriptor = unsafe { AtomicU64::from_ptr(entry_ptr) };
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
                                    // SAFETY: barriers and TLB invalidation only.
                                    unsafe {
                                        flush_tlb_pages(virt, 1);
                                    }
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
                            "Aarch64 AddressSpace::protect rollback failed at {virt:#x}: {error}"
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
        // SAFETY: orders prior descriptor clears before TLB invalidations.
        unsafe {
            asm!("dsb ishst", options(nostack, preserves_flags));
        }
        for &(page, _) in batch {
            // SAFETY: bracketed by `dsb ishst` above and `dsb ish; isb` below.
            unsafe {
                invalidate_tlb_one(page);
            }
        }
        // SAFETY: waits for inner-shareable TLB invalidations before returning
        // physical frames to the pool.
        unsafe {
            asm!("dsb ish", "isb", options(nostack, preserves_flags));
        }
        for &(_, entry) in batch {
            if entry & COW_BIT == 0 {
                self.dealloc_user_frame(entry);
            }
        }
    }

    // Release AArch64/HVF `quickjs-loop` evidence: once the custom VM stopped
    // remapping full static reservations, the remaining instantiate/drop cost
    // was dominated by these hooks calling decommit/protect/commit one page at
    // a time. Range coalescing moved the dirty median from 44 ms to 22 ms and
    // cut Store teardown from 52.0 ms to 3.0 ms over five runs.
    fn decommit_committed_subranges(&self, range: VirtRange) -> Result<(), AddressSpaceError> {
        validate_range(range)?;
        let mut state = self.state.lock();
        self.swap
            .discard(self, state.reservations.take_swap_entries_in(range));
        let removal = state.reservations.take_committed_intersections(range)?;
        // A substitution inside the range is dropped without freeing the
        // run's frames, as a withdraw would.
        self.drop_substituted_parts(&removal.substituted);
        for subrange in removal.ranges {
            self.decommit_mapped_outside(subrange, &removal.substituted)?;
        }
        let retired = state.cow_images.release_mapped_pages(&removal.cow_pages);
        drop(state);
        self.free_cow_batches(retired);
        Ok(())
    }

    /// The leaf pointer of every page of `virt`, when every one of them
    /// is a valid descriptor. Nothing is changed.
    fn present_leaf_ptrs(&self, virt: VirtRange) -> Result<Vec<*mut u64>, AddressSpaceError> {
        let mut leaves = Vec::with_capacity(virt.byte_len / PAGE);
        for offset in (0..virt.byte_len).step_by(PAGE) {
            let leaf = self
                .leaf_ptr(virt.start.raw() + offset)
                .ok_or(AddressSpaceError::NotCommitted)?;
            // SAFETY: the pointer came from a walk of live tables, which
            // are never freed while the address space lives.
            let entry = unsafe { leaf.read_volatile() };
            if entry & VALID == 0 {
                return Err(AddressSpaceError::NotCommitted);
            }
            leaves.push(leaf);
        }
        Ok(leaves)
    }

    /// The leaf pointer of every page of `virt`, when every one of them
    /// is a valid descriptor, a swap descriptor, or a demand-zero marker.
    /// Nothing is changed.
    fn substitutable_leaf_ptrs(&self, virt: VirtRange) -> Result<Vec<*mut u64>, AddressSpaceError> {
        let mut leaves = Vec::with_capacity(virt.byte_len / PAGE);
        for offset in (0..virt.byte_len).step_by(PAGE) {
            let leaf = self
                .leaf_ptr(virt.start.raw() + offset)
                .ok_or(AddressSpaceError::NotCommitted)?;
            // SAFETY: as in `present_leaf_ptrs`.
            let entry = unsafe { leaf.read_volatile() };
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

    /// Drop the leaves of a substituted range, freeing no frame, and
    /// shoot the range down on every processor before returning.
    ///
    /// The frames behind a substitution belong to the run's owner or to a
    /// device. Pages with no valid leaf are left alone.
    fn drop_substituted_leaves(&self, virt: VirtRange) {
        let mut dropped = false;
        for offset in (0..virt.byte_len).step_by(PAGE) {
            dropped |= matches!(
                self.unmap_4k_no_flush(virt.start.raw() + offset),
                Ok(UnmapLeaf::Present(_))
            );
        }
        if dropped {
            // SAFETY: barriers and an inner-shareable invalidation only.
            unsafe {
                flush_tlb_pages(virt.start.raw(), virt.byte_len / PAGE);
            }
        }
    }

    /// [`Self::drop_substituted_leaves`] for each part a tracker
    /// reported, to run before the rest of the range is unmapped.
    fn drop_substituted_parts(&self, parts: &[VirtRange]) {
        for part in parts {
            self.drop_substituted_leaves(*part);
        }
    }

    /// [`Self::decommit_mapped_range`] for the part of `range` outside
    /// `substituted`, whose leaves are already gone.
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

    /// Rewrite the leaves of the committed or swapped-out, unsubstituted
    /// `virt` to `physical` with `pte_flags`, give the pool frames they
    /// had back, release the swap tokens of the pages that were swapped
    /// out, and mark the range substituted.
    ///
    /// The reservation lock is held from the check, across every leaf
    /// rewrite and the shootdown, to the bookkeeping. Each leaf goes
    /// through an invalid descriptor (break before make), and the old
    /// frames are freed only after the inner-shareable invalidation has
    /// completed on every processor.
    fn substitute_leaves(
        &self,
        virt: VirtRange,
        physical: usize,
        pte_flags: u64,
    ) -> Result<(), AddressSpaceError> {
        let mut state = self.state.lock();
        state.reservations.check_substitutable(virt)?;
        let leaves = self.substitutable_leaf_ptrs(virt)?;
        let mut replaced = Vec::with_capacity(leaves.len());
        let mut had_valid = false;
        // Break before make: the output address and the memory type both
        // change, which the architecture does not allow in place. Each
        // leaf is invalidated atomically (so a racing demand-zero fault cannot
        // slip a frame in between), every processor is shot down if any valid
        // descriptor existed, and only then are the new entries written.
        for leaf in &leaves {
            // SAFETY: as in `present_leaf_ptrs`, and the lock is held.
            let entry = unsafe { AtomicU64::from_ptr(*leaf) }.swap(0, Ordering::AcqRel);
            if entry & VALID != 0 {
                had_valid = true;
                if entry & COW_BIT == 0 {
                    replaced.push(entry);
                }
            }
        }
        if had_valid {
            // SAFETY: barriers and an inner-shareable invalidation only.
            unsafe {
                flush_tlb_pages(virt.start.raw(), virt.byte_len / PAGE);
            }
        }
        for (index, leaf) in leaves.into_iter().enumerate() {
            // SAFETY: as above.
            unsafe {
                leaf.write_volatile(
                    ((physical + index * PAGE) as u64)
                        | pte_flags
                        | PAGE_DESCRIPTOR
                        | AF
                        | SH_INNER,
                );
            }
        }
        // SAFETY: orders the new entries before any later walk.
        unsafe {
            asm!("dsb ishst", "isb", options(nostack, preserves_flags));
        }
        for entry in replaced {
            self.dealloc_user_frame(entry);
        }
        // The swapped-out pages' leaves are already the substitution's,
        // which `discard` leaves alone; it only queues their tokens.
        let substituted = state.reservations.record_substitute(virt)?;
        self.swap.discard(self, substituted.swapped);
        let retired = state
            .cow_images
            .release_mapped_pages(&substituted.cow_pages);
        drop(state);
        self.free_cow_batches(retired);
        Ok(())
    }

    fn ensure_accessible_subranges(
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

    fn ensure_demand_zero_subranges(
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
        let owner = current_user_memory_owner(crate::current_processor_runtime().logical_id());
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
        // Committing over a swapped-out page throws its contents away:
        // the runtime asked for fresh anonymous memory here. Clearing
        // the descriptor is what `map_4k_no_flush` needs to see, and the
        // extent behind the token still has to be given back.
        self.swap.discard(self, state.take_swap_entries_in(virt));

        let mut mapped_pages = 0;
        for offset in (0..virt.byte_len).step_by(PAGE) {
            let virt_addr = virt.start.raw() + offset;
            let phys = match self.alloc_user_frame() {
                Ok(phys) => phys,
                Err(error) => {
                    self.rollback_partial_commit(virt.start.raw(), mapped_pages);
                    return Err(error);
                }
            };
            if let Err(error) = self.map_4k_no_flush(virt_addr, phys, pte_flags) {
                self.dealloc_user_phys(phys);
                self.rollback_partial_commit(virt.start.raw(), mapped_pages);
                return Err(error);
            }
            mapped_pages += 1;
        }
        if mapped_pages != 0 {
            // SAFETY: barriers and inner-shareable TLB invalidations for the
            // newly committed pages.
            unsafe {
                flush_tlb_pages(virt.start.raw(), mapped_pages);
            }
        }

        let owner = current_user_memory_owner(crate::current_processor_runtime().logical_id());
        self.swap
            .discard(self, state.record_commit(virt, flags, owner)?);
        Ok(())
    }

    /// Page-table attributes for one device region.
    ///
    /// The MAIR index is the whole difference between a register window
    /// and ordinary memory: index 7 is Device-nGnRnE, which forbids the
    /// reordering, gathering and early write acknowledgement that make a
    /// register file misbehave. A prefetchable region — a framebuffer,
    /// an aperture — is real memory behind a bus window and says so, so
    /// it keeps the normal cacheable attributes. Write-combining memory
    /// selects index 6, Normal non-cacheable: stores may gather, and no
    /// cache holds a line another agent reads without snooping.
    fn device_pte(&self, attributes: DeviceRegionAttributes) -> u64 {
        let index = match attributes.kind {
            MemoryKind::Device => crate::PAGE_ATTR_DEVICE_INDEX,
            MemoryKind::Normal => ATTR_NORMAL,
            MemoryKind::WriteCombining => crate::PAGE_ATTR_NORMAL_NC_INDEX,
        };
        let access = if attributes.writable {
            AP_KERNEL_RW
        } else {
            AP_KERNEL_RO
        };
        // A device never holds instructions the guest may run.
        (index << crate::PAGE_ATTR_INDEX_SHIFT) | PXN | UXN | access
    }

    /// Give one pinned run back to the user pool with the layout it was
    /// allocated with.
    fn free_pinned_run(&self, phys: usize, bytes: usize, align: usize) {
        let layout = Layout::from_size_align(bytes, align)
            .unwrap_or_else(|_| panic!("Aarch64 pinned run has an invalid layout"));
        let ptr = NonNull::new(self.hhdm_ptr(phys))
            .unwrap_or_else(|| panic!("Aarch64 pinned run has a null HHDM pointer"));
        deallocate_user_run_on(crate::current_processor_runtime().logical_id(), ptr, layout);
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
            // SAFETY: barriers and inner-shareable TLB invalidations for the
            // newly protected present pages.
            unsafe {
                flush_tlb_pages(first, pages);
            }
        }
        state.record_protect(virt, flags)?;
        Ok(())
    }
}

/// The level-3 descriptor encoding swap works through.
///
/// A swap entry is an invalid descriptor (bit 0 clear, so the MMU ignores
/// every other bit) with [`SWAP_MARKER`] set and the token above it. No
/// invalid descriptor is cached by the TLB, so turning one into a valid
/// one, or into zero, needs no invalidation; the reverse is what `detach`
/// broadcasts.
impl SwapLeafFormat for Aarch64UserAddressSpace {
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
        // Replaces the leaf with the swap descriptor without flushing yet;
        // `SwapSpace` calls `detached` once per contiguous run, broadcasting
        // the invalidations and waiting (`dsb ish`) before any frame is read.
        if let Some(current) = self.leaf_entry(addr.raw())
            && current & COW_BIT != 0
        {
            return Err(AddressSpaceError::Substituted);
        }
        let old_entry = self.replace_4k_no_flush(addr.raw(), swap_descriptor(token))?;
        let frame = self.hhdm_ptr((old_entry & PT_ADDR_MASK) as usize);
        Ok(NonNull::new(frame)
            .unwrap_or_else(|| panic!("Aarch64 swap-out found a null HHDM pointer for a frame")))
    }

    fn detached(&self, start: VirtAddr, pages: usize) {
        // SAFETY: a TLB invalidation has no memory-safety preconditions.
        unsafe {
            flush_tlb_pages(start.raw(), pages);
        }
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
            .leaf_ptr(addr.raw())
            .ok_or(AddressSpaceError::NotSwapped)?;
        // SAFETY: the walk above ran through live tables, and the leaf is
        // written only under the reservation lock the caller holds.
        let current = unsafe { entry_ptr.read_volatile() };
        if swap_descriptor_token(current) != Some(expected) {
            return Err(AddressSpaceError::NotSwapped);
        }
        let phys = (frame.as_ptr() as usize)
            .checked_sub(self.physical_memory_offset)
            .expect("a user frame lies in the kernel's physical memory map");
        let descriptor = (phys as u64) | pte_flags | PAGE_DESCRIPTOR | AF | SH_INNER;
        if flags.contains(PageFlags::EXECUTE) {
            // The bytes were written through the direct map, and the frame's
            // earlier user may have left its own code in an instruction
            // cache: publish them before the leaf makes them fetchable.
            crate::make_instructions_coherent(frame.as_ptr(), PAGE);
        }
        // SAFETY: orders the restored frame's bytes before the descriptor write.
        unsafe {
            asm!("dmb ishst", options(nostack, preserves_flags));
        }
        // SAFETY: as above; publishes the new page descriptor while holding
        // `self.state`.
        unsafe {
            entry_ptr.write_volatile(descriptor);
        }
        // SAFETY: orders the descriptor before any walk that can see it.
        unsafe {
            asm!("dsb ishst", "isb", options(nostack, preserves_flags));
        }
        Ok(())
    }

    fn clear_swapped(&self, addr: VirtAddr) {
        let Some(entry_ptr) = self.leaf_ptr(addr.raw()) else {
            return;
        };
        // SAFETY: as in `attach`.
        let entry = unsafe { entry_ptr.read_volatile() };
        if swap_descriptor_token(entry).is_none() {
            return;
        }
        // SAFETY: as above.
        unsafe {
            entry_ptr.write_volatile(0);
        }
    }

    fn test_and_clear_accessed(&self, addr: VirtAddr) -> Option<PageAge> {
        let entry_ptr = self.leaf_ptr(addr.raw())?;
        // SAFETY: as in `attach`.
        let entry = unsafe { entry_ptr.read_volatile() };
        if entry & VALID == 0 || entry & COW_BIT != 0 {
            return None;
        }
        // The descriptor is present and only this lock's holder makes one
        // absent, so clearing the bit by an atomic AND cannot touch a swap
        // entry's token bits; it can race `set_access_flag` and hardware
        // updates, which the AND does not lose.
        // SAFETY: as above; the descriptor is aligned.
        let previous = unsafe { AtomicU64::from_ptr(entry_ptr) }.fetch_and(!AF, Ordering::AcqRel);
        Some(if previous & AF != 0 {
            PageAge::Hot
        } else {
            PageAge::Cold
        })
    }

    fn accessed_cleared(&self, start: VirtAddr, pages: usize) {
        // SAFETY: a TLB invalidation has no memory-safety preconditions.
        unsafe {
            flush_tlb_pages(start.raw(), pages);
        }
    }
}

impl InstalledAddressSpace for Aarch64UserAddressSpace {
    fn installed() -> &'static Self {
        user_as()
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

impl AddressSpace for Aarch64UserAddressSpace {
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
        // The unmap pass skips every page that has no pool frame to give
        // back: a substituted part, whose frames are not the pool's, and a
        // swapped page, whose leaf `discard` clears. An invalid leaf
        // anywhere else is still refused.
        let mut frameless = removed.substituted.clone();
        frameless.extend(
            removed
                .swapped
                .iter()
                .map(|entry| VirtRange::new(entry.addr, PAGE)),
        );
        frameless.sort_by_key(|part| part.start.raw());
        self.swap.discard(self, removed.swapped);
        // A substitution inside the range is dropped without freeing the
        // run's frames, as a withdraw would.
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

    /// One allocation out of the user pool, taken on the executing
    /// processor. One allocation, so the run is contiguous by
    /// construction: the buddy allocator has no way to answer a single
    /// request with two blocks. Zeroed, because a device sees this
    /// memory before its driver writes a descriptor into it. No
    /// translation changes, so no lock and no shootdown.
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
        let raw =
            allocate_user_run_zeroed_on(crate::current_processor_runtime().logical_id(), layout)
                .map_err(|_| AddressSpaceError::OutOfFrames)?;
        let phys = raw.as_ptr() as usize - self.physical_memory_offset;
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

    /// Ordinary memory attributes, not the device ones
    /// `substitute_device` computes: these bytes are somebody's buffer,
    /// and a second holder that reached them uncached would see a
    /// picture the first holder's stores had not reached yet. The
    /// reservation lock is held across the rewrite: see
    /// [`Self::substitute_leaves`].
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
        let pte_flags = page_flags_to_pte(flags)?;
        self.substitute_leaves(virt, physical.start as usize, pte_flags)
    }

    /// The region's own attributes, from [`Self::device_pte`]. The
    /// reservation lock is held across the rewrite: see
    /// [`Self::substitute_leaves`].
    fn substitute_device(
        &self,
        virt: VirtRange,
        region: DeviceRegion,
    ) -> Result<(), AddressSpaceError> {
        validate_range(virt)?;
        if !region.is_frame_aligned() || region.physical.bytes as usize != virt.byte_len {
            return Err(AddressSpaceError::Misaligned);
        }
        let pte_flags = self.device_pte(region.attributes);
        self.substitute_leaves(virt, region.physical.start as usize, pte_flags)
    }

    /// The reservation lock is held from the check that `virt` is
    /// substituted, across the allocation of every fresh frame and every
    /// leaf rewrite, to the bookkeeping. Frames are all allocated
    /// before the first leaf changes, so running out leaves the
    /// substitution in place.
    fn restore(&self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        validate_range(virt)?;
        let mut state = self.state.lock();
        let regions = state.reservations.substituted_regions(virt)?;
        let mut page_flags = Vec::with_capacity(virt.byte_len / PAGE);
        for region in &regions {
            let pte_flags = page_flags_to_pte(region.flags)?;
            page_flags.extend(core::iter::repeat_n(
                pte_flags,
                region.range.byte_len / PAGE,
            ));
        }
        let leaves = self.present_leaf_ptrs(virt)?;
        let mut fresh = Vec::with_capacity(leaves.len());
        for _ in &leaves {
            match self.alloc_user_frame() {
                Ok(phys) => fresh.push(phys),
                Err(error) => {
                    for phys in fresh {
                        self.dealloc_user_phys(phys);
                    }
                    return Err(error);
                }
            }
        }
        // Break before make, as in `substitute_leaves`. What was shown
        // here is not ours to free.
        for leaf in &leaves {
            // SAFETY: as in `substitute_leaves`.
            unsafe { leaf.write_volatile(0) };
        }
        // SAFETY: barriers and an inner-shareable invalidation only.
        unsafe {
            flush_tlb_pages(virt.start.raw(), virt.byte_len / PAGE);
        }
        for ((leaf, phys), pte_flags) in leaves.into_iter().zip(fresh).zip(page_flags) {
            // SAFETY: as in `substitute_leaves`.
            unsafe {
                leaf.write_volatile((phys as u64) | pte_flags | PAGE_DESCRIPTOR | AF | SH_INNER);
            }
        }
        // SAFETY: orders the new entries before any later walk.
        unsafe {
            asm!("dsb ishst", "isb", options(nostack, preserves_flags));
        }
        state.reservations.record_restore(virt)
    }

    /// The reservation lock is held across the leaf removal, the
    /// shootdown and the bookkeeping. Nothing is allocated.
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
        // Validated here rather than at the first fault: a fault-time
        // commit has no way to report a bad flag combination.
        let _ = page_flags_to_pte(flags)?;
        let mut state = self.state.lock();
        state.reservations.precheck_commit(virt)?;
        // One walk per leaf table, not per page: every page of a block
        // shares the table the walk builds, and this runs under the
        // reservation lock on every store creation.
        for block in virt.block_starts(LEAF_TABLE_SPAN) {
            self.ensure_leaf_table(block.raw());
        }
        // `MemoryOwner::NONE` on purpose, and it is load-bearing on this
        // backend: the swap policy's aging pass walks an owner's
        // committed regions, and a demand-commit region's pages are not
        // resident until something faults on them. Offering the policy a
        // fiber stack would also let it take away the very stack a fault
        // handler is standing on.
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
        let entry_ptr = self
            .leaf_ptr(virt)
            .ok_or(AddressSpaceError::NotDemandCommit)?;
        let phys = (frame.as_ptr() as usize)
            .checked_sub(self.physical_memory_offset)
            .ok_or(AddressSpaceError::Misaligned)?;
        // SAFETY: the walk above ran through live tables, and the leaf
        // it names belongs to a prepared demand-commit region, which
        // only the fiber running on it ever faults on.
        let entry = unsafe { entry_ptr.read_volatile() };
        if entry & VALID != 0 {
            return Err(AddressSpaceError::Overlap);
        }
        let descriptor = (phys as u64) | pte_flags | PAGE_DESCRIPTOR | AF | SH_INNER;
        // SAFETY: as above; the store publishes a complete descriptor for the
        // demand-committed page.
        unsafe {
            entry_ptr.write_volatile(descriptor);
        }
        // SAFETY: orders the descriptor before any walk that can see it.
        unsafe {
            asm!("dsb ishst", "isb", options(nostack, preserves_flags));
        }
        // No TLB maintenance and no shootdown: the architecture does not
        // let a TLB hold an invalid descriptor, so the page going from
        // invalid to valid is one no processor can have cached, and the
        // barriers above are the whole of the ordering it needs.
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
        let committed = match self.state.lock().reservations.lookup(addr) {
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
        // A substitution has no pool frames to copy and free.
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
            let raw = match allocate_user_frame_uninit_on(
                crate::current_processor_runtime().logical_id(),
            ) {
                Ok(raw) => raw,
                Err(_) => {
                    for frame in frames {
                        self.dealloc_user_phys(frame.phys_addr());
                    }
                    return Err(AddressSpaceError::OutOfFrames);
                }
            };
            // SAFETY: `raw` is a freshly allocated exclusive `PAGE`-byte frame
            // in HHDM, disjoint from `chunk`.
            unsafe {
                ptr::copy_nonoverlapping(chunk.as_ptr(), raw.as_ptr(), PAGE);
            }
            let phys = raw.as_ptr() as usize - self.physical_memory_offset;
            frames.push(PhysFrame::from_phys_addr(phys));
        }
        // SAFETY: orders image frame writes before any descriptor publishes them.
        unsafe {
            asm!("dmb ishst", options(nostack, preserves_flags));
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
                self.dealloc_user_phys(frame.phys_addr());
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
            self.ensure_leaf_table(block.raw());
        }
        let mut leaves = Vec::with_capacity(page_count);
        let mut old_private = Vec::new();
        let mut had_valid = false;
        for offset in (0..virt.byte_len).step_by(PAGE) {
            let leaf = self
                .leaf_ptr(virt.start.raw() + offset)
                .expect("leaf table was just ensured");
            // Atomically clear the leaf first (break-before-make, and prevents
            // a concurrent demand-zero fault from slipping a frame into a slot
            // we are replacing with a CoW leaf).
            // SAFETY: `leaf` is an aligned level-3 descriptor in a live table
            // and `state` is held.
            let old = unsafe { AtomicU64::from_ptr(leaf) }.swap(0, Ordering::AcqRel);
            if old & VALID != 0 {
                had_valid = true;
                if old & COW_BIT == 0 {
                    old_private.push(old);
                }
            }
            leaves.push(leaf);
        }
        if had_valid {
            // SAFETY: barriers and inner-shareable TLB invalidation only.
            unsafe {
                flush_tlb_pages(virt.start.raw(), page_count);
            }
        }
        let frames = state
            .cow_images
            .frames_if_live(image)
            .expect("image stayed live under the reservation lock");
        for (leaf, frame) in leaves.into_iter().zip(frames.iter().copied()) {
            let descriptor =
                (frame.phys_addr() as u64) | cow_pte_flags | PAGE_DESCRIPTOR | AF | SH_INNER;
            // SAFETY: `leaf` is invalid and `state` is held.
            unsafe {
                leaf.write_volatile(descriptor);
            }
        }
        // SAFETY: orders the new descriptors before any later walk.
        unsafe {
            asm!("dsb ishst", "isb", options(nostack, preserves_flags));
        }

        state.cow_images.add_mapped_pages(image, page_count);
        let owner = current_user_memory_owner(crate::current_processor_runtime().logical_id());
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
        let old = unsafe { leaf.read_volatile() };
        if old & VALID == 0 {
            return Ok(false);
        }
        if old & COW_BIT == 0 {
            if old & AP_MASK == AP_KERNEL_RW {
                // SAFETY: barriers and TLB invalidation only.
                unsafe {
                    flush_tlb_pages(page_va.raw(), 1);
                }
                return Ok(true);
            }
            return Ok(false);
        }
        if region.cow_image.is_none() {
            return Ok(false);
        }

        let src_phys = (old & PT_ADDR_MASK) as usize;
        let dst_phys = self.alloc_relocation_frame(src_phys)?;
        let dst_ptr = self.hhdm_ptr(dst_phys);
        // SAFETY: `src_phys` is a live shared image frame kept alive under
        // `state`, and `dst_phys` is a freshly allocated exclusive frame.
        unsafe {
            ptr::copy_nonoverlapping(self.hhdm_ptr(src_phys) as *const u8, dst_ptr, PAGE);
        }
        if region.flags.contains(PageFlags::EXECUTE) {
            crate::make_instructions_coherent(dst_ptr, PAGE);
        }
        let pte_flags = page_flags_to_pte(region.flags)?;
        // SAFETY: orders the copied bytes before publishing the new leaf.
        unsafe {
            asm!("dmb ishst", options(nostack, preserves_flags));
        }
        // Break before make: invalidate old shared leaf, shoot down, then install
        // the private writable descriptor.
        // SAFETY: `leaf` is a live level-3 slot and `state` is held.
        unsafe {
            leaf.write_volatile(0);
        }
        // SAFETY: barriers and inner-shareable TLB invalidation only.
        unsafe {
            flush_tlb_pages(page_va.raw(), 1);
        }
        let new_descriptor = (dst_phys as u64) | pte_flags | PAGE_DESCRIPTOR | AF | SH_INNER;
        // SAFETY: `leaf` is invalid and `state` is held.
        unsafe {
            leaf.write_volatile(new_descriptor);
        }
        // SAFETY: orders the new descriptor before retrying the store.
        unsafe {
            asm!("dsb ishst", "isb", options(nostack, preserves_flags));
        }

        let image = state.reservations.record_cow_break(page_va)?;
        let retired = state.cow_images.release_mapped_pages(&[(image, 1)]);
        drop(state);
        self.free_cow_batches(retired);
        Ok(true)
    }
}

fn page_flags_to_pte(flags: PageFlags) -> Result<u64, AddressSpaceError> {
    if flags.is_empty() {
        return Err(AddressSpaceError::InvalidFlags);
    }
    let attr_index = if flags.contains(PageFlags::TAGGED) {
        if !crate::tagging::Aarch64AllocationTags::checking() {
            return Err(AddressSpaceError::InvalidFlags);
        }
        crate::tagging::PAGE_ATTR_NORMAL_TAGGED_INDEX
    } else {
        ATTR_NORMAL
    };
    let mut pte = (attr_index << crate::PAGE_ATTR_INDEX_SHIFT) | PXN | UXN;
    if flags.contains(PageFlags::WRITE) {
        pte |= AP_KERNEL_RW;
    } else {
        pte |= AP_KERNEL_RO;
    }
    if flags.contains(PageFlags::EXECUTE) {
        pte &= !PXN;
        if crate::cfi::branch_target_identification_enabled() {
            pte |= GP;
        }
    }
    Ok(pte)
}

unsafe extern "C" {
    static __helios_text_start: u8;
    static __helios_text_end: u8;
}

/// Marks every executable page of the kernel's `.text` segment with the
/// Stage-1 Guarded Page (`GP`, bit 50) attribute in `TTBR1_EL1` and
/// invalidates the inner-shareable TLB.
///
/// Called once on the bootstrap processor when `FEAT_BTI` is present, before
/// any secondary processor starts. Panics if the kernel text mapping is
/// missing or straddles an unexpected block descriptor.
pub(crate) fn guard_kernel_text(physical_memory_offset: usize) {
    let start = core::ptr::addr_of!(__helios_text_start) as usize;
    let end = core::ptr::addr_of!(__helios_text_end) as usize;
    assert!(
        start < end && start.is_multiple_of(PAGE) && end.is_multiple_of(PAGE),
        "AArch64 kernel text range [{start:#x}, {end:#x}) is not page-aligned"
    );
    let root = (read_ttbr1_el1() + physical_memory_offset) as *mut u64;
    let mut va = start;
    let mut guarded_entries = 0usize;
    while va < end {
        let l0_idx = (va >> 39) & 0x1ff;
        let l1_idx = (va >> 30) & 0x1ff;
        let l2_idx = (va >> 21) & 0x1ff;
        let l3_idx = (va >> 12) & 0x1ff;
        // SAFETY: `root` points to the live 512-entry L0 kernel table in HHDM
        // and `l0_idx` is masked to `0..512`.
        let l0_slot = unsafe { root.add(l0_idx) };
        // SAFETY: `TTBR1_EL1` holds the live 4-level kernel page table
        // reachable through HHDM, and no other processor mutates it during
        // bootstrap bring-up.
        let l0_entry = unsafe { l0_slot.read_volatile() };
        assert!(
            l0_entry & TABLE_DESCRIPTOR == TABLE_DESCRIPTOR,
            "AArch64 kernel text {va:#x} has no L0 table descriptor"
        );
        let l1 = ((l0_entry & PT_ADDR_MASK) as usize + physical_memory_offset) as *mut u64;
        // SAFETY: `l1` is a live 512-entry L1 table in HHDM and `l1_idx` is
        // masked to `0..512`.
        let l1_slot = unsafe { l1.add(l1_idx) };
        // SAFETY: `l1_slot` points to an aligned L1 descriptor during single-core
        // bootstrap bring-up.
        let l1_entry = unsafe { l1_slot.read_volatile() };
        assert!(
            l1_entry & TABLE_DESCRIPTOR == TABLE_DESCRIPTOR,
            "AArch64 kernel text {va:#x} is not mapped via an L1 table descriptor"
        );
        let l2 = ((l1_entry & PT_ADDR_MASK) as usize + physical_memory_offset) as *mut u64;
        // SAFETY: `l2` is a live 512-entry L2 table in HHDM and `l2_idx` is
        // masked to `0..512`.
        let l2_slot = unsafe { l2.add(l2_idx) };
        // SAFETY: `l2_slot` points to an aligned L2 descriptor during single-core
        // bootstrap bring-up.
        let l2_entry = unsafe { l2_slot.read_volatile() };
        assert!(
            l2_entry & VALID != 0,
            "AArch64 kernel text {va:#x} has no valid L2 descriptor"
        );
        if l2_entry & TABLE_DESCRIPTOR != TABLE_DESCRIPTOR {
            // 2 MiB block descriptor covering kernel text.
            let block_span = 2 * 1024 * 1024;
            let block_start = va & !(block_span - 1);
            let block_end = block_start + block_span;
            assert!(
                block_start >= start && block_end <= end,
                "AArch64 kernel text {va:#x} shares a 2 MiB block [{block_start:#x}, \
                 {block_end:#x}) with non-text sections"
            );
            if l2_entry & PXN == 0 {
                // SAFETY: `l2_slot` is a live executable 2 MiB kernel text
                // block descriptor during single-core bootstrap bring-up.
                unsafe {
                    l2_slot.write_volatile(l2_entry | GP);
                }
                guarded_entries += 1;
            }
            va = block_end;
            continue;
        }
        let l3 = ((l2_entry & PT_ADDR_MASK) as usize + physical_memory_offset) as *mut u64;
        // SAFETY: `l3` is a live 512-entry L3 table in HHDM and `l3_idx` is
        // masked to `0..512`.
        let l3_slot = unsafe { l3.add(l3_idx) };
        // SAFETY: `l3_slot` points to an aligned L3 descriptor during single-core
        // bootstrap bring-up.
        let l3_entry = unsafe { l3_slot.read_volatile() };
        assert!(
            l3_entry & VALID != 0,
            "AArch64 kernel text {va:#x} has no valid L3 descriptor"
        );
        if l3_entry & PXN == 0 {
            // SAFETY: `l3_slot` is a live executable 4 KiB kernel text page
            // descriptor during single-core bootstrap bring-up.
            unsafe {
                l3_slot.write_volatile(l3_entry | GP);
            }
            guarded_entries += 1;
        }
        va += PAGE;
    }
    assert!(
        guarded_entries > 0,
        "AArch64 kernel text [{start:#x}, {end:#x}) had no executable pages to guard"
    );
    // SAFETY: broadcasts TLB invalidation for all EL1 translations so every
    // processor observes `GP=1` on kernel text before executing indirect
    // branches.
    unsafe {
        asm!(
            "dsb ishst",
            "tlbi vmalle1is",
            "dsb ish",
            "isb",
            options(nostack, preserves_flags),
        );
    }
}

fn read_ttbr1_el1() -> usize {
    let value: usize;
    // SAFETY: reading `TTBR1_EL1` at EL1 has no side effects or memory-safety
    // preconditions.
    unsafe {
        asm!("mrs {value}, ttbr1_el1", value = out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value & PT_ADDR_MASK as usize
}

/// Invalidates the inner-shareable TLB entry for the page containing `virt`.
///
/// # Safety
///
/// Broadcasts an EL1 TLB invalidation for `virt >> 12`; the caller must
/// bracket it with the `dsb ishst` and `dsb ish; isb` barriers required by
/// ARMv8-A.
unsafe fn invalidate_tlb_one(virt: usize) {
    let va_page = virt >> 12;
    // SAFETY: `tlbi vaale1is` invalidates a translation entry by VA and has no
    // memory-safety preconditions beyond executing at EL1.
    unsafe {
        asm!("tlbi vaale1is, {va_page}", va_page = in(reg) va_page, options(nostack, preserves_flags));
    }
}

/// Invalidates the inner-shareable TLB entries for `pages` consecutive 4 KiB
/// pages starting at `start`.
///
/// # Safety
///
/// Broadcasts EL1 TLB invalidations across the inner-shareable domain; requires
/// execution at EL1.
unsafe fn flush_tlb_pages(start: usize, pages: usize) {
    if pages == 0 {
        return;
    }
    // SAFETY: orders prior page-table writes before TLB invalidation.
    unsafe {
        asm!("dsb ishst", options(nostack, preserves_flags));
    }
    for page in 0..pages {
        // SAFETY: `invalidate_tlb_one` is bracketed by `dsb ishst` above and
        // `dsb ish; isb` below.
        unsafe {
            invalidate_tlb_one(start + page * PAGE);
        }
    }
    // SAFETY: waits for all inner-shareable TLB invalidations to complete and
    // synchronizes the instruction stream.
    unsafe {
        asm!("dsb ish", "isb", options(nostack, preserves_flags));
    }
}

/// Boot-time singleton holding the live `Aarch64UserAddressSpace`.
/// `install_user_address_space` is the only writer; the runtime
/// custom-virtual-memory hooks are the only readers. The Once means
/// the AS is in BSS until the first `call_once`, after which every
/// access is a single atomic load.
static USER_AS: Once<Aarch64UserAddressSpace> = Once::new();

/// Maps a physical MMIO region as Device-nGnRnE in the higher-half direct
/// map using heap-backed page tables and returns its virtual base address.
pub(crate) fn map_device_mmio(physical_base: usize, size: usize) -> usize {
    user_as().map_device_mmio(physical_base, size)
}

/// Ensures `physical_base..physical_base + size` is accessible in the
/// higher-half direct map for an ACPI AML `SystemMemory` operation region,
/// returning its virtual base address.
///
/// Regions already mapped in the direct map (RAM, ACPI NVS, or previously
/// mapped device blocks) return immediately without taking the VMM lock;
/// unmapped MMIO regions are mapped as Device-nGnRnE 2 MiB blocks first.
pub(crate) fn ensure_acpi_memory(
    physical_base: usize,
    size: usize,
    physical_memory_offset: usize,
) -> usize {
    assert!(size != 0, "AArch64 ACPI memory access has zero size");
    let virt = physical_base
        .checked_add(physical_memory_offset)
        .unwrap_or_else(|| panic!("AArch64 ACPI physical mapping overflow at {physical_base:#x}"));
    let last_virt = virt
        .checked_add(size - 1)
        .unwrap_or_else(|| panic!("AArch64 ACPI virtual range overflow at {virt:#x}+{size:#x}"));
    if is_el1_readable(virt) && (virt / PAGE == last_virt / PAGE || is_el1_readable(last_virt)) {
        return virt;
    }
    map_device_mmio(physical_base, size)
}

/// Checks via the hardware stage-1 EL1 address-translation instruction
/// whether `virtual_address` currently resolves to a valid mapping.
fn is_el1_readable(virtual_address: usize) -> bool {
    let par: u64;
    // SAFETY: `at s1e1r` performs a read-only translation probe and reports
    // success (`PAR_EL1.F == 0`) or fault (`PAR_EL1.F == 1`) without trapping.
    unsafe {
        asm!(
            "at s1e1r, {address}",
            "isb",
            "mrs {par}, par_el1",
            address = in(reg) virtual_address,
            par = out(reg) par,
            options(nomem, nostack, preserves_flags),
        );
    }
    par & 1 == 0
}

/// Initialise the boot-time user address space and register its
/// runtime custom-virtual-memory hooks. Must be called once on the
/// bootstrap hart, before any runtime engine is constructed. The
/// runtime's first reserved-memory call dispatches through the kernel's
/// `runtime_memory::install_hooks` table to the function pointers below.
pub fn install_user_address_space(physical_memory_offset: usize) {
    USER_AS.call_once(|| Aarch64UserAddressSpace::new(physical_memory_offset));
    runtime_memory::install_hooks(&AARCH64_VMM_HOOKS);
    helios_kernel::install_swap_hooks(&AARCH64_SWAP_HOOKS);
    install_residency_hooks(&AARCH64_RESIDENCY_HOOKS);
    install_fiber_stack_hooks(&AARCH64_FIBER_STACK_HOOKS);
}

/// The machine's one user address space.
pub(crate) fn user_address_space() -> &'static Aarch64UserAddressSpace {
    user_as()
}

fn user_as() -> &'static Aarch64UserAddressSpace {
    USER_AS
        .get()
        .expect("Aarch64UserAddressSpace accessed before install_user_address_space")
}

/// Runtime custom-virtual-memory hook table for the aarch64 backend.
/// Address-space mutations and copy-on-write memory images route through the
/// singleton `Aarch64UserAddressSpace`.
pub static AARCH64_VMM_HOOKS: RuntimeMemoryHooks =
    runtime_memory::runtime_memory_hooks::<Aarch64UserAddressSpace>();

/// The kernel's view of this backend's swap surface.
pub static AARCH64_SWAP_HOOKS: SwapVmHooks =
    swap_vm_hooks::<Aarch64UserAddressSpace>(crate::read_counter);

/// The kernel's view of how much of the user pool each instance holds.
pub static AARCH64_RESIDENCY_HOOKS: ResidencyVmHooks =
    residency_vm_hooks::<Aarch64UserAddressSpace>();

/// Builds the tagged linear view of usable RAM in TTBR1.
pub(crate) fn build_tagged_view(
    physical_memory_offset: usize,
    handoff: &crate::LimineBootHandoff,
) -> TaggedView {
    let address_space = user_as();
    assert_eq!(address_space.physical_memory_offset, physical_memory_offset);
    address_space.build_tagged_view(handoff)
}

/// The arena's address-space surface for this backend.
///
/// Separate from [`AARCH64_VMM_HOOKS`] because it is a different
/// contract: that one answers the runtime's C mmap ABI, this one is the
/// typed route the kernel's fiber-stack arena takes to the same address
/// space, and one of its entries runs in page-fault context where the
/// other's may not.
static AARCH64_FIBER_STACK_HOOKS: FiberStackVmHooks =
    FiberStackVmHooks::for_address_space::<Aarch64UserAddressSpace>(AllocationTagHooks::of::<
        crate::tagging::Aarch64AllocationTags,
    >());

/// Resolves an access-flag fault raised by the swap policy's aging pass.
pub fn resolve_access_flag_fault(addr: usize) -> bool {
    let Some(address_space) = USER_AS.get() else {
        return false;
    };
    address_space.set_access_flag(VirtAddr::new(addr))
}

/// Lock-free classification of a write permission fault in the user address space.
pub fn classify_write_fault(addr: usize) -> WriteFaultAction {
    let Some(address_space) = USER_AS.get() else {
        return WriteFaultAction::Unhandled;
    };
    address_space.classify_write_fault(VirtAddr::new(addr))
}

/// Lock-free check of whether `addr`'s user leaf descriptor is currently `VALID`.
pub fn is_page_present(addr: usize) -> bool {
    let Some(address_space) = USER_AS.get() else {
        return false;
    };
    address_space.is_page_present(VirtAddr::new(addr))
}

/// Flushes stale TLB translations for the page containing `addr`.
pub fn invalidate_local_page(addr: usize) {
    // SAFETY: barriers and inner-shareable TLB invalidation only.
    unsafe {
        flush_tlb_pages(addr & !(PAGE - 1), 1);
    }
}

/// Resolves a copy-on-write write fault on the faulting fiber's stack.
pub fn resolve_cow_fault(addr: usize) -> Result<bool, AddressSpaceError> {
    let Some(address_space) = USER_AS.get() else {
        return Ok(false);
    };
    address_space.resolve_cow_fault(VirtAddr::new(addr))
}

/// Lock-free resolution of a translation fault on a demand-zero page.
pub fn resolve_demand_zero_fault(
    addr: usize,
    is_write: bool,
    is_exec: bool,
) -> Result<bool, AddressSpaceError> {
    let Some(address_space) = USER_AS.get() else {
        return Ok(false);
    };
    address_space.resolve_demand_zero_fault(VirtAddr::new(addr), is_write, is_exec)
}
