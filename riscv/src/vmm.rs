//! Sv48 paging for the RISC-V backend.
//!
//! Limine enters the kernel in supervisor mode with Sv48 paging already
//! enabled, the kernel mapped in the higher half (`0xffffffff80000000..`),
//! and physical memory mapped through the higher-half direct map (HHDM).
//! This module adopts Limine's live Sv48 root table, maps any MMIO windows
//! not already covered by the HHDM on demand, and carves a lower-half
//! user-VA window `0x0000_2000_0000_0000..0x0000_4000_0000_0000` (32 TiB)
//! for [`RiscvUserAddressSpace`] dynamic mappings.
//!
//! # Why Sv48 and not Sv39
//!
//! The user window has to hold the runtime's linear-memory
//! reservations, and those are what let Cranelift drop bounds checks:
//! one 4 GiB reservation plus a 32 MiB guard region per pooled slot,
//! a thousand slots per engine, two engines. Sv39's entire 512 GiB
//! address space cannot hold one engine's worth. Sv48 gives 256 TiB,
//! and the window carved here matches the x86 backend's so a VA in a
//! fault trace reads the same on both.
//!
//! # Why user pages are not marked `U`
//!
//! Every helios thread runs in supervisor mode, guest wasm included:
//! the "user" window is a range the kernel owns on a guest's behalf,
//! not a privilege boundary. An S-mode load or store to a page with
//! `PTE_USER` set faults unless `sstatus.SUM` is set, and an S-mode
//! instruction fetch from one faults regardless of `SUM` — which the
//! runtime's compiled code, mapped in this window, would hit on its
//! first call. So these mappings are supervisor-only, exactly like the
//! aarch64 backend's `AP_KERNEL_RW`.
//!
//! # SMP
//!
//! Limine starts every secondary hart on the same Sv48 root table as the
//! bootstrap hart; [`activate_paging`] still refreshes `satp` and flushes
//! the local TLB on secondary entry and hotplug restart. Every
//! address-space mutation invalidates this hart's TLB entries and
//! dispatches one `sbi_rt::remote_sfence_vma` range fence to every other
//! running hart (a stopped hart flushes on restart), after the last
//! page-table write and before any frame goes back to the user-memory
//! pool.

extern crate alloc;

use alloc::alloc::{Layout, alloc_zeroed};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ptr;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use helios_hal::device::{DeviceRegion, DeviceRegionAttributes, DmaPlacement};
use helios_hal::iommu::PhysicalRange;
use helios_hal::pmm::PhysFrame;
use helios_hal::vmm::{
    AddressSpace, AddressSpaceError, CowImageId, DetachedPage, PageAge, PageFlags, PutBackError,
    SwapToken, Translation, VirtAddr, VirtRange,
};
use helios_kernel::runtime_memory::{self, RuntimeMemoryHooks};
use helios_kernel::{
    AllocationTagHooks, CowImageTable, FiberStackVmHooks, InstalledAddressSpace, MemoryOwner,
    ReservationLookup, ReservationTracker, ResidencyVmHooks, SwapLeafFormat, SwapSpace,
    SwapVmHooks, VaCursor, WriteFaultAction, allocate_user_frame_uninit_on,
    allocate_user_frame_uninit_on_node, allocate_user_frame_zeroed_on, allocate_user_run_zeroed_on,
    current_user_memory_owner, deallocate_user_frame_on, deallocate_user_run_on,
    install_fiber_stack_hooks, install_residency_hooks, ranges_outside, residency_vm_hooks,
    swap_vm_hooks, user_frame_node, validate_range,
};
use spin::{Mutex, Once};

const PAGE_SHIFT: u32 = 12;
const PAGE_SIZE: usize = 1 << PAGE_SHIFT;
const PTE_COUNT: usize = 512;
/// Bytes one leaf table maps: every entry of one table, a page each.
const LEAF_TABLE_SPAN: usize = PAGE_SIZE * PTE_COUNT;
const LEVEL_BITS: u32 = 9;
/// Sv48 resolves a virtual address through four page-table levels; the
/// root table is level 3 and the leaf table level 0.
const LEVELS: usize = 4;
const SV48_VA_BITS: u32 = 48;
const SV48_PA_BITS: u32 = 56;

const PTE_VALID: u64 = 1 << 0;
const PTE_READ: u64 = 1 << 1;
const PTE_WRITE: u64 = 1 << 2;
const PTE_EXECUTE: u64 = 1 << 3;
const PTE_ACCESSED: u64 = 1 << 6;
const PTE_DIRTY: u64 = 1 << 7;
/// RSW bit 0 (bit 8) reserved for supervisor software by the RISC-V
/// Privileged Spec, marking a valid read-only copy-on-write leaf backed by a
/// shared image frame in `cow_images`.
const PTE_COW: u64 = 1 << 8;
/// RSW bit 1 (bit 9) reserved for supervisor software by the RISC-V
/// Privileged Spec, marking an invalid leaf (`PTE_VALID == 0`) as a swap entry.
///
/// With V clear the hardware ignores every other bit of the entry, so the
/// whole word is the kernel's. Keeping `PTE_SWAP` on RSW bit 1 makes it
/// disjoint from `PTE_COW` (bit 8). An all-zero entry stays "reserved, never
/// committed": a token is never zero, so no token encodes to zero.
const PTE_SWAP: u64 = 1 << 9;
/// Software bit 54 (above the 44-bit Sv48 PPN field [53:10]) marking an
/// invalid (`PTE_VALID == 0`, `PTE_SWAP == 0`) demand-zero leaf whose zeroed
/// frame is materialized lock-free on first access.
const PTE_DEMAND_ZERO: u64 = 1 << 54;
const PTE_PPN_SHIFT: u32 = 10;
const PTE_FLAGS_MASK: u64 = (1 << PTE_PPN_SHIFT) - 1;
const PTE_LEAF_MASK: u64 = PTE_READ | PTE_WRITE | PTE_EXECUTE;

const fn demand_zero_entry(pte_flags: u64) -> u64 {
    PTE_DEMAND_ZERO | (pte_flags & PTE_LEAF_MASK)
}

const fn is_demand_zero_entry(entry: u64) -> bool {
    entry & (PTE_VALID | PTE_SWAP) == 0 && entry & PTE_DEMAND_ZERO != 0
}

/// Encodes `token` into an invalid Sv48 leaf: `PTE_SWAP` set with V clear and
/// the 32-bit token in the PPN field (bits 10..42). No inversion: the L1TF
/// hazard that makes x86 invert the field is an Intel microarchitecture
/// behaviour.
const fn swap_entry(token: SwapToken) -> u64 {
    PTE_SWAP | ((token.raw() as u64) << PTE_PPN_SHIFT)
}

/// Decodes the swap token an entry carries, or `None` for a valid leaf, an
/// empty entry, or anything else that is not a valid swap entry.
const fn swap_entry_token(entry: u64) -> Option<SwapToken> {
    if entry & (PTE_VALID | PTE_SWAP) != PTE_SWAP {
        return None;
    }
    let token = entry >> PTE_PPN_SHIFT;
    if token > u32::MAX as u64 {
        return None;
    }
    SwapToken::new(token as u32)
}

const SATP_MODE_SHIFT: u32 = 60;
const SATP_MODE_MASK: u64 = 0xf << SATP_MODE_SHIFT;
const SATP_MODE_SV48: u64 = 9 << SATP_MODE_SHIFT;
const SATP_PPN_MASK: u64 = (1 << 44) - 1;

const GIB: usize = 1 << 30;
/// Bytes one root-level leaf maps in Sv48: 512 GiB.
const KERNEL_IDENTITY_BYTES: usize = 1 << (PAGE_SHIFT + LEVEL_BITS * (LEVELS as u32 - 1));

/// User-VA window. Lives in the lower canonical half (root entries 64..128),
/// clear of Limine's higher-half direct map and kernel image, and matches the
/// x86 backend's window so fault traces read alike.
const USER_VA_BASE: usize = 0x0000_2000_0000_0000;
const USER_VA_END: usize = 0x0000_4000_0000_0000;

/// Pages whose entries one decommit batch holds before flushing.
///
/// A frame must not go back to the user-memory pool while another hart
/// can still have a translation for it, so the old entries are kept
/// until the shootdown for their range has been acknowledged. Batching
/// bounds that on-stack array while keeping the shootdown count to one
/// SBI call per 128 pages instead of one per page.
const TLB_DECOMMIT_BATCH_PAGES: usize = 128;

fn level_index(virt: usize, level: usize) -> usize {
    (virt >> (PAGE_SHIFT + LEVEL_BITS * level as u32)) & (PTE_COUNT - 1)
}

fn level_span(level: usize) -> usize {
    1 << (PAGE_SHIFT + LEVEL_BITS * level as u32)
}

fn entry_phys(entry: u64) -> usize {
    ((entry >> PTE_PPN_SHIFT) << PAGE_SHIFT) as usize
}

/// The slot of entry `index` in `table`.
///
/// # Safety
///
/// `table` is a live, 4 KiB-aligned page table and `index < PTE_COUNT`.
unsafe fn pte_slot(table: *mut [u64; PTE_COUNT], index: usize) -> *mut u64 {
    debug_assert!(index < PTE_COUNT);
    // SAFETY: the caller's contract keeps the offset inside the table.
    unsafe { table.cast::<u64>().add(index) }
}

/// Loads a page-table entry with acquire ordering.
///
/// Every entry a walker can reach without an exclusive lock is published by
/// [`store_pte`], so an entry read here is ordered after whatever its writer
/// did before publishing it: a new table's zeroing or a frame's initialization.
///
/// # Safety
///
/// `entry` is an 8-byte-aligned entry of a live page table.
unsafe fn load_pte(entry: *const u64) -> u64 {
    // SAFETY: the caller's contract guarantees `entry` is aligned and live;
    // a 64-bit atomic load on RV64 is single-copy atomic.
    unsafe { AtomicU64::from_ptr(entry.cast_mut()) }.load(Ordering::Acquire)
}

/// Publishes a page-table entry with release ordering, so a hart that loads it
/// with [`load_pte`] sees everything written before the store.
///
/// # Safety
///
/// `entry` is an 8-byte-aligned entry of a live page table, and no other hart
/// concurrently stores to `entry` (either because the caller holds the owning
/// lock, or because the slot belongs to a prepared demand-commit page that only
/// the faulting fiber populates).
unsafe fn store_pte(entry: *mut u64, value: u64) {
    // SAFETY: the caller's contract guarantees `entry` is aligned, live, and
    // serialized against concurrent writers to the same slot.
    unsafe { AtomicU64::from_ptr(entry) }.store(value, Ordering::Release);
}

#[repr(align(4096))]
struct PageTable(UnsafeCell<[u64; PTE_COUNT]>);

// SAFETY: `RESTART_ROOT_TABLE` is only mutated under `RESTART_TABLE_LOCK`
// before `sbi_rt::hart_start` publishes it to a restarting hart.
unsafe impl Sync for PageTable {}

impl PageTable {
    const fn new() -> Self {
        Self(UnsafeCell::new([0; PTE_COUNT]))
    }

    fn entries_ptr(&self) -> *mut [u64; PTE_COUNT] {
        self.0.get()
    }
}

/// Scratch root page table used exclusively during SBI HSM hotplug restart so
/// `_hart_restart` can turn Sv48 paging on at its physical address before
/// jumping into the higher-half kernel and switching to the live root table.
static RESTART_ROOT_TABLE: PageTable = PageTable::new();
static RESTART_TABLE_LOCK: Mutex<()> = Mutex::new(());
static MMIO_MAP_LOCK: Mutex<()> = Mutex::new(());

static PHYSICAL_MEMORY_OFFSET: AtomicUsize = AtomicUsize::new(0);
static KERNEL_VIRTUAL_BASE: AtomicUsize = AtomicUsize::new(0);
static KERNEL_PHYSICAL_BASE: AtomicUsize = AtomicUsize::new(0);
static PAGING_ROOT_PHYS: AtomicUsize = AtomicUsize::new(0);
static USER_AS: Once<RiscvUserAddressSpace> = Once::new();

pub(crate) fn physical_memory_offset() -> usize {
    let offset = PHYSICAL_MEMORY_OFFSET.load(Ordering::Acquire);
    assert!(
        offset != 0,
        "physical memory offset read before adopt_limine_paging"
    );
    offset
}

pub(crate) fn phys_to_virt(phys: usize) -> usize {
    phys.checked_add(physical_memory_offset())
        .unwrap_or_else(|| panic!("physical address {phys:#x} overflows HHDM"))
}

pub(crate) fn hhdm_virt_to_phys(virt: usize) -> usize {
    let offset = physical_memory_offset();
    virt.checked_sub(offset)
        .unwrap_or_else(|| panic!("HHDM address {virt:#x} is below offset {offset:#x}"))
}

pub(crate) fn kernel_virt_to_phys(virt: usize) -> usize {
    let vbase = KERNEL_VIRTUAL_BASE.load(Ordering::Acquire);
    let pbase = KERNEL_PHYSICAL_BASE.load(Ordering::Acquire);
    assert!(
        vbase != 0,
        "kernel virtual base read before adopt_limine_paging"
    );
    let offset = virt.checked_sub(vbase).unwrap_or_else(|| {
        panic!("kernel virtual address {virt:#x} precedes kernel base {vbase:#x}")
    });
    pbase
        .checked_add(offset)
        .unwrap_or_else(|| panic!("kernel physical address overflow for virtual address {virt:#x}"))
}

pub(crate) fn kernel_satp() -> u64 {
    let root_phys = PAGING_ROOT_PHYS.load(Ordering::Acquire);
    assert!(
        root_phys != 0,
        "Sv48 root table not installed before kernel_satp"
    );
    SATP_MODE_SV48 | (root_phys as u64 >> PAGE_SHIFT)
}

/// Adopts the live Sv48 page-table root installed by Limine and initializes
/// [`RiscvUserAddressSpace`].
///
/// # Safety
/// Must be called exactly once on the bootstrap hart before any secondary hart
/// starts or any dynamic mapping is created.
pub unsafe fn adopt_limine_paging(
    hhdm_offset: usize,
    kernel_virtual_base: usize,
    kernel_physical_base: usize,
) -> &'static RiscvUserAddressSpace {
    let satp = riscv::register::satp::read().bits() as u64;
    assert_eq!(
        satp & SATP_MODE_MASK,
        SATP_MODE_SV48,
        "Limine did not enter the RISC-V kernel in Sv48 mode (satp={satp:#x})"
    );
    let root_phys = ((satp & SATP_PPN_MASK) << PAGE_SHIFT) as usize;
    assert!(
        root_phys != 0 && root_phys.is_multiple_of(PAGE_SIZE),
        "Limine Sv48 root table address {root_phys:#x} is invalid"
    );
    PHYSICAL_MEMORY_OFFSET.store(hhdm_offset, Ordering::Release);
    KERNEL_VIRTUAL_BASE.store(kernel_virtual_base, Ordering::Release);
    KERNEL_PHYSICAL_BASE.store(kernel_physical_base, Ordering::Release);
    PAGING_ROOT_PHYS.store(root_phys, Ordering::Release);

    let root_table = phys_to_virt(root_phys) as *mut [u64; PTE_COUNT];
    let first_user = level_index(USER_VA_BASE, LEVELS - 1);
    let last_user = level_index(USER_VA_END - 1, LEVELS - 1);
    for index in first_user..=last_user {
        // SAFETY: `root_table` is the active Sv48 root table mapped through
        // Limine's HHDM, and `index < PTE_COUNT`.
        let slot = unsafe { pte_slot(root_table, index) };
        // SAFETY: `slot` is an aligned entry of the live root table.
        let entry = unsafe { load_pte(slot) };
        assert_eq!(
            entry & PTE_VALID,
            0,
            "Limine pre-populated Sv48 root entry {index} inside the user-VA window"
        );
    }

    USER_AS.call_once(|| RiscvUserAddressSpace::new(root_phys))
}

/// Switch the calling hart onto the adopted Sv48 root table and flush its TLB.
///
/// # Safety
/// `adopt_limine_paging` must have completed on the bootstrap hart before any
/// hart calls this function.
pub unsafe fn activate_paging() {
    let satp = kernel_satp();
    // SAFETY: `adopt_limine_paging` completed before this call, `satp`
    // encodes Sv48 mode and the page-aligned physical address of the shared
    // root table, and `sfence.vma zero, zero` flushes any stale translations.
    unsafe {
        core::arch::asm!(
            "csrw satp, {satp}",
            "sfence.vma zero, zero",
            satp = in(reg) satp,
            options(nostack, preserves_flags),
        );
    }
    let installed = riscv::register::satp::read().bits() as u64;
    assert!(
        installed == satp,
        "hart does not support Sv48 paging: satp reads {installed:#x} after writing {satp:#x}"
    );
}

/// Builds a temporary Sv48 root table for SBI HSM hotplug restart containing
/// the live kernel's upper half (`256..512`) plus a 512 GiB RWX identity leaf
/// covering `restart_phys`.
pub(crate) fn build_restart_satp(restart_phys: usize) -> u64 {
    let _guard = RESTART_TABLE_LOCK.lock();
    let root_phys = PAGING_ROOT_PHYS.load(Ordering::Acquire);
    assert!(
        root_phys != 0,
        "Sv48 root table not installed before build_restart_satp"
    );
    let live_root = phys_to_virt(root_phys) as *mut [u64; PTE_COUNT];
    // SAFETY: `RESTART_TABLE_LOCK` serializes writes to `RESTART_ROOT_TABLE`,
    // and no hart reads it until `sbi_rt::hart_start` publishes its `satp`.
    let restart_entries = unsafe { &mut *RESTART_ROOT_TABLE.entries_ptr() };
    for entry in restart_entries.iter_mut() {
        *entry = 0;
    }
    // Upper-half root entries (`256..512`) hold Limine's higher-half kernel and
    // HHDM mappings. Read each slot atomically instead of forming `&[u64; 512]`
    // over the live root table while other harts may mutate entries in it.
    for (index, dst) in restart_entries.iter_mut().enumerate().skip(256) {
        // SAFETY: `live_root` is the active Sv48 root table mapped in HHDM and
        // `index < PTE_COUNT`.
        let slot = unsafe { pte_slot(live_root, index) };
        // SAFETY: `slot` is an aligned entry of the live root table.
        *dst = unsafe { load_pte(slot) };
    }

    let id_idx =
        (restart_phys >> (PAGE_SHIFT + LEVEL_BITS * (LEVELS as u32 - 1))) & (PTE_COUNT - 1);
    assert!(
        id_idx < 256,
        "restart entry physical address {restart_phys:#x} lies outside the lower 256 TiB"
    );
    let ppn = ((id_idx as u64) << (LEVEL_BITS * (LEVELS as u32 - 1))) << PTE_PPN_SHIFT;
    restart_entries[id_idx] =
        ppn | PTE_VALID | PTE_READ | PTE_WRITE | PTE_EXECUTE | PTE_ACCESSED | PTE_DIRTY;
    core::sync::atomic::fence(Ordering::SeqCst);

    let table_phys = kernel_virt_to_phys(RESTART_ROOT_TABLE.entries_ptr() as usize);
    SATP_MODE_SV48 | (table_phys as u64 >> PAGE_SHIFT)
}

/// Ensures physical MMIO range `phys..phys + bytes` is mapped read-write in
/// the higher-half direct map and returns its virtual base address.
///
/// Any page or superpage already mapped at `phys + hhdm_offset -> phys` with
/// read+write permission (for example Limine's lower-4 GiB HHDM superpages) is
/// reused untouched; unmapped pages (such as 64-bit PCI BARs above 4 GiB) are
/// mapped with 4 KiB supervisor RW leaves on demand.
pub(crate) fn map_mmio_range(phys: usize, bytes: usize) -> usize {
    assert!(
        bytes != 0,
        "cannot map a zero-length MMIO range at {phys:#x}"
    );
    let hhdm = physical_memory_offset();
    let end = phys
        .checked_add(bytes)
        .unwrap_or_else(|| panic!("MMIO range {phys:#x}+{bytes:#x} overflows usize"));
    let page_start = phys & !(PAGE_SIZE - 1);
    let page_end = (end + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    let root_phys = PAGING_ROOT_PHYS.load(Ordering::Acquire);
    assert!(
        root_phys != 0,
        "map_mmio_range called before adopt_limine_paging"
    );

    let _guard = MMIO_MAP_LOCK.lock();
    let root_table = phys_to_virt(root_phys) as *mut [u64; PTE_COUNT];
    let mut cursor = page_start;
    let mut mapped_any = false;
    while cursor < page_end {
        let virt = cursor
            .checked_add(hhdm)
            .unwrap_or_else(|| panic!("MMIO address {cursor:#x} overflows HHDM"));
        let mut table = root_table;
        let mut covered_span = None;
        for level in (1..LEVELS).rev() {
            let index = level_index(virt, level);
            // SAFETY: `table` points to a live Sv48 page table mapped in HHDM
            // and `index < PTE_COUNT`.
            let entry_ptr = unsafe { pte_slot(table, index) };
            // SAFETY: `entry_ptr` is an aligned entry of a live page table.
            let entry = unsafe { load_pte(entry_ptr) };
            if entry & PTE_VALID != 0 {
                if entry & PTE_LEAF_MASK != 0 {
                    let span = level_span(level);
                    let leaf_phys = entry_phys(entry);
                    let expected_leaf_phys = cursor & !(span - 1);
                    assert!(
                        leaf_phys == expected_leaf_phys
                            && (entry & (PTE_READ | PTE_WRITE)) == (PTE_READ | PTE_WRITE),
                        "Sv48 HHDM leaf at {virt:#x} (level {level}) maps {leaf_phys:#x} \
                         with flags {entry:#x}, expected RW mapping of {expected_leaf_phys:#x}"
                    );
                    covered_span = Some(span - (cursor & (span - 1)));
                    break;
                }
                table = phys_to_virt(entry_phys(entry)) as *mut [u64; PTE_COUNT];
            } else {
                let layout = Layout::from_size_align(PAGE_SIZE, PAGE_SIZE)
                    .expect("Sv48 page-table layout is well-formed");
                // SAFETY: `layout` has non-zero `PAGE_SIZE` size and alignment.
                let raw = unsafe { alloc_zeroed(layout) };
                let raw = NonNull::new(raw).expect("Sv48 MMIO page-table allocation failed");
                let child_phys = hhdm_virt_to_phys(raw.as_ptr() as usize);
                let new_entry = ((child_phys as u64) >> PAGE_SHIFT) << PTE_PPN_SHIFT | PTE_VALID;
                // SAFETY: `entry_ptr` is an aligned entry of a live page table
                // and `MMIO_MAP_LOCK` serializes MMIO page-table mutations;
                // release ordering publishes the zeroed child table before it
                // becomes reachable.
                unsafe { store_pte(entry_ptr, new_entry) };
                table = raw.as_ptr().cast::<[u64; PTE_COUNT]>();
            }
        }
        if let Some(advance) = covered_span {
            cursor = cursor.saturating_add(advance);
            continue;
        }
        let leaf_index = level_index(virt, 0);
        // SAFETY: `table` is a live level-0 page table and `leaf_index < PTE_COUNT`.
        let leaf_ptr = unsafe { pte_slot(table, leaf_index) };
        // SAFETY: `leaf_ptr` is an aligned entry of a live page table.
        let existing = unsafe { load_pte(leaf_ptr) };
        if existing & PTE_VALID != 0 {
            assert!(
                entry_phys(existing) == cursor
                    && (existing & (PTE_READ | PTE_WRITE)) == (PTE_READ | PTE_WRITE),
                "Sv48 HHDM 4K leaf at {virt:#x} conflicts with MMIO physical address {cursor:#x}"
            );
        } else {
            let ppn = (cursor as u64) >> PAGE_SHIFT;
            // SAFETY: `leaf_ptr` points to an empty leaf PTE under `MMIO_MAP_LOCK`.
            unsafe {
                store_pte(
                    leaf_ptr,
                    (ppn << PTE_PPN_SHIFT)
                        | PTE_VALID
                        | PTE_READ
                        | PTE_WRITE
                        | PTE_ACCESSED
                        | PTE_DIRTY,
                );
            }
            mapped_any = true;
        }
        cursor += PAGE_SIZE;
    }
    if mapped_any {
        let virt_start = page_start + hhdm;
        flush_tlb_pages(virt_start, (page_end - page_start) / PAGE_SIZE);
    }
    phys + hhdm
}

/// Get the user address space registered at boot. Returns `None`
/// before [`adopt_limine_paging`] has run.
pub fn user_address_space() -> Option<&'static RiscvUserAddressSpace> {
    USER_AS.get()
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

/// Sv48-backed user address space. Tracks reservations in a software
/// table; commit/decommit/protect mutate live page-table entries
/// hanging off the kernel root table at the root indices that fall
/// inside [`USER_VA_BASE`..`USER_VA_END`].
pub struct RiscvUserAddressSpace {
    root_phys: usize,
    va_cursor: VaCursor,
    state: Mutex<AddressSpaceState>,
    /// Everything about swapping a page that is not this backend's leaf
    /// encoding or TLB work: the order of a swap-out, the frame, the
    /// bookkeeping rollback, the orphan queue and the ageing walk. This
    /// backend supplies the leaf through [`SwapLeafFormat`].
    ///
    /// Lock order is `state` then the space's own `orphans`; the drain
    /// takes only `orphans`.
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

/// The access a page fault was raised for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FaultAccess {
    Load,
    Store,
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

    /// The flags a hart that does not update them in hardware (Svade)
    /// faults on until software sets them: accessed for every access,
    /// dirty for a store.
    const fn tracked_flags(self) -> u64 {
        match self {
            Self::Store => PTE_ACCESSED | PTE_DIRTY,
            Self::Load | Self::Fetch => PTE_ACCESSED,
        }
    }
}

impl RiscvUserAddressSpace {
    fn new(root_phys: usize) -> Self {
        Self {
            root_phys,
            va_cursor: VaCursor::new(USER_VA_BASE, USER_VA_END),
            state: Mutex::new(AddressSpaceState::new()),
            swap: SwapSpace::new(),
        }
    }

    /// Resolves a page fault the hardware raised on a leaf that is valid
    /// and grants the access: reports whether the instruction can simply
    /// run again.
    ///
    /// Two causes look alike from the trap. A hart without hardware
    /// accessed/dirty updates (Svade) faults on a leaf whose A bit (or D
    /// bit, for a store) is clear, which the ageing pass arms by clearing
    /// A; setting it here is what makes the next scan read the page as
    /// hot. And a hart may have cached the leaf while it was invalid (a
    /// swap entry that [`SwapLeafFormat::attach`] has since made valid
    /// from another hart): a local fence drops that translation. Both end
    /// the same way, a full local `sfence.vma` and a retry, so one step
    /// covers them.
    ///
    /// Returns `false` when the address is outside the user window, has no
    /// valid leaf, or the leaf does not grant the access: the fault then
    /// belongs to the CoW handler, the swap or stack classifier, or the
    /// runtime.
    ///
    /// Runs in trap context with no lock, so it races every writer of the
    /// leaf: swap-out turning it into a swap entry, `protect`, `decommit`.
    /// The flags are set with a compare-exchange against the entry that
    /// was read, and an entry that changed is judged again rather than
    /// written over: a plain store of the old value with the bit set would
    /// resurrect a mapping to a frame already returned to the pool.
    pub(crate) fn resolve_spurious_fault(&self, addr: VirtAddr, access: FaultAccess) -> bool {
        let virt = addr.page_floor().raw();
        if !(USER_VA_BASE..USER_VA_END).contains(&virt) {
            return false;
        }
        let Some(entry_ptr) = self.leaf_entry(virt) else {
            return false;
        };
        // SAFETY: `leaf_entry` walked live tables, which are never freed
        // while the address space lives, to an aligned entry.
        let leaf = unsafe { AtomicU64::from_ptr(entry_ptr) };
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
        // A full local fence, not one scoped to the address: `sfence.vma`
        // with an address operand orders and invalidates only leaf entries
        // for that address, and this hart may instead have cached an
        // invalid non-leaf entry, from before `ensure_intermediate` built
        // the table under a later commit. Only the full fence clears it,
        // and a spurious fault is rare enough to pay for it.
        fence_local_all();
        true
    }

    fn free_cow_batches(&self, batches: Vec<Box<[PhysFrame]>>) {
        for frames in batches {
            for frame in frames.iter() {
                self.dealloc_user_phys(frame.phys_addr());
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

    /// Page-table attributes for one device region.
    ///
    /// RISC-V's base translation carries no memory type: whether an
    /// access is cacheable and reorderable is a physical memory
    /// attribute of the address, fixed by the platform, not something
    /// a leaf PTE selects. (Svpbmt adds one, and QEMU's `virt` does not
    /// offer it, so this backend negotiates no Svpbmt.) So a register
    /// window is an ordinary valid leaf pointing into the platform's I/O
    /// space, and the region's `kind` changes nothing here — it is
    /// already true of the address. A write-combining region is reached
    /// with whatever the platform's attributes of its address say, which
    /// for a device aperture is I/O memory: stronger ordering than the
    /// kind asks for, never weaker.
    /// Execute is never granted: a device holds no instructions the
    /// guest may run.
    fn device_pte(&self, attributes: DeviceRegionAttributes) -> u64 {
        if attributes.writable {
            PTE_READ | PTE_WRITE
        } else {
            PTE_READ
        }
    }

    /// Give one pinned run back to the user pool with the layout it was
    /// allocated with.
    fn free_pinned_run(&self, phys: usize, bytes: usize, align: usize) {
        let layout = Layout::from_size_align(bytes, align)
            .unwrap_or_else(|_| panic!("RISC-V pinned run has an invalid layout"));
        let ptr = NonNull::new(phys_to_virt(phys) as *mut u8)
            .unwrap_or_else(|| panic!("RISC-V pinned run has a null pointer"));
        deallocate_user_run_on(crate::current_hart_id(), ptr, layout);
    }

    fn carve_reservation(&self, byte_len: usize) -> Option<VirtRange> {
        self.state
            .lock()
            .reservations
            .reuse_free_range(byte_len)
            .or_else(|| self.va_cursor.carve(byte_len))
    }

    /// The root table this address space maps through, reached through HHDM.
    fn root_table(&self) -> *mut [u64; PTE_COUNT] {
        phys_to_virt(self.root_phys) as *mut [u64; PTE_COUNT]
    }

    /// The table `table[index]` points at, building it first when the entry is
    /// empty.
    ///
    /// The new table is zeroed before the entry that makes it reachable is
    /// stored, and the store is a release: a hart walking these tables without
    /// the reservation lock ([`Self::leaf_entry`], which the demand-commit
    /// fault path calls) loads the entry with acquire and so reads the table's
    /// zeroed words, never stale contents from before the zeroing.
    ///
    /// # Safety
    ///
    /// `table` is a live, 4 KiB-aligned page table, `index < PTE_COUNT`, and
    /// the caller holds the reservation lock so no other hart stores to it.
    unsafe fn ensure_intermediate(
        table: *mut [u64; PTE_COUNT],
        index: usize,
    ) -> *mut [u64; PTE_COUNT] {
        // SAFETY: the caller's contract guarantees `table` is live and
        // `index < PTE_COUNT`.
        let slot = unsafe { pte_slot(table, index) };
        // SAFETY: `slot` is an aligned entry of a live page table.
        let entry = unsafe { load_pte(slot) };
        if entry & PTE_VALID != 0 {
            assert!(
                entry & PTE_LEAF_MASK == 0,
                "Sv48 user-VA index {index:#x} collides with a leaf mapping"
            );
            return phys_to_virt(entry_phys(entry)) as *mut [u64; PTE_COUNT];
        }
        let layout = Layout::from_size_align(PAGE_SIZE, PAGE_SIZE)
            .expect("Sv48 page-table layout is well-formed");
        // SAFETY: `layout` has non-zero `PAGE_SIZE` size and alignment.
        let raw = unsafe { alloc_zeroed(layout) };
        let raw = NonNull::new(raw).expect("Sv48 page-table allocation failed");
        let phys = hhdm_virt_to_phys(raw.as_ptr() as usize);
        let new_entry = ((phys as u64) >> PAGE_SHIFT) << PTE_PPN_SHIFT | PTE_VALID;
        // SAFETY: the caller holds the reservation lock; release ordering
        // publishes the zeroed child table before making it reachable.
        unsafe { store_pte(slot, new_entry) };
        raw.as_ptr().cast::<[u64; PTE_COUNT]>()
    }

    /// Pointer to the leaf entry for `virt`, allocating the
    /// intermediate tables the walk is missing.
    ///
    /// The caller holds this address space's reservation lock, so no
    /// other hart is editing its tables.
    fn ensure_leaf_entry(&self, virt: usize) -> *mut u64 {
        let mut table = self.root_table();
        for level in (1..LEVELS).rev() {
            // SAFETY: `table` is a live page table, `level_index < PTE_COUNT`,
            // and the caller holds the reservation lock.
            table = unsafe { Self::ensure_intermediate(table, level_index(virt, level)) };
        }
        // SAFETY: `table` is a live leaf page table and `level_index(virt, 0) < PTE_COUNT`.
        unsafe { pte_slot(table, level_index(virt, 0)) }
    }

    /// Pointer to the leaf entry for `virt`, or `None` when the walk
    /// runs into a missing table.
    ///
    /// Takes no lock so the demand-commit fault path can call it concurrently
    /// with other harts. Intermediate tables are never freed while the address
    /// space lives, and every entry is loaded with acquire ordering to pair
    /// with [`Self::ensure_intermediate`]'s release store.
    fn leaf_entry(&self, virt: usize) -> Option<*mut u64> {
        let mut table = self.root_table();
        for level in (1..LEVELS).rev() {
            let index = level_index(virt, level);
            // SAFETY: `table` is the root or a table named by a valid entry
            // (and intermediate tables are never freed), and `index < PTE_COUNT`.
            let slot = unsafe { pte_slot(table, index) };
            // SAFETY: `slot` is an aligned entry of a live page table.
            let entry = unsafe { load_pte(slot) };
            if entry & PTE_VALID == 0 {
                return None;
            }
            assert!(
                entry & PTE_LEAF_MASK == 0,
                "Sv48 user VA {virt:#x} resolves through a leaf mapping at level {level}"
            );
            table = phys_to_virt(entry_phys(entry)) as *mut [u64; PTE_COUNT];
        }
        // SAFETY: `table` is a live leaf page table and `level_index(virt, 0) < PTE_COUNT`.
        Some(unsafe { pte_slot(table, level_index(virt, 0)) })
    }

    /// Builds every table level above the leaf for `virt`, leaving the
    /// leaf entry itself absent.
    ///
    /// The caller holds this address space's reservation lock, which is
    /// what makes `ensure_intermediate`'s heap allocation safe here and
    /// impossible in fault context.
    fn ensure_leaf_table(&self, virt: usize) {
        let mut table = self.root_table();
        for level in (1..LEVELS).rev() {
            // SAFETY: `table` is a live page table, `level_index < PTE_COUNT`,
            // and the caller holds the reservation lock.
            table = unsafe { Self::ensure_intermediate(table, level_index(virt, level)) };
        }
    }

    /// Unmaps every page of `virt` a demand commit mapped, leaving the
    /// pages nothing ever faulted on alone.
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
        let entry_ptr = self.ensure_leaf_entry(virt);
        // SAFETY: `entry_ptr` points to a live leaf PTE and the caller holds
        // the reservation lock.
        let entry = unsafe { load_pte(entry_ptr) };
        if entry & PTE_VALID != 0 || is_demand_zero_entry(entry) {
            return Err(AddressSpaceError::Overlap);
        }
        let ppn = (phys as u64) >> PAGE_SHIFT;
        // SAFETY: `entry_ptr` points to a live leaf PTE, the reservation lock
        // is held, and release ordering publishes the zeroed frame before it
        // becomes reachable.
        unsafe {
            store_pte(
                entry_ptr,
                (ppn << PTE_PPN_SHIFT) | flags | PTE_VALID | PTE_ACCESSED | PTE_DIRTY,
            );
        }
        Ok(())
    }

    fn map_demand_zero_pages(
        &self,
        virt: VirtRange,
        pte_flags: u64,
    ) -> Result<(), AddressSpaceError> {
        let marker = demand_zero_entry(pte_flags);
        let start = virt.start.raw();
        let end = start + virt.byte_len;
        let mut cursor = start;
        let mut marked_pages = 0usize;

        while cursor < end {
            let block_start = cursor & !(LEAF_TABLE_SPAN - 1);
            let block_end = block_start.saturating_add(LEAF_TABLE_SPAN).min(end);
            self.ensure_leaf_table(cursor);
            let first_slot = (cursor - block_start) / PAGE_SIZE;
            let page_count = (block_end - cursor) / PAGE_SIZE;
            let leaf_base = self
                .leaf_entry(block_start)
                .expect("leaf table was just ensured");
            for offset in 0..page_count {
                // SAFETY: `leaf_base` is slot 0 of a live 512-entry level-0
                // table and `first_slot + offset < PTE_COUNT`.
                let entry_ptr = unsafe { leaf_base.add(first_slot + offset) };
                // SAFETY: `entry_ptr` is an aligned leaf PTE under `state`.
                let existing = unsafe { load_pte(entry_ptr) };
                if existing != 0 {
                    self.rollback_partial_demand_zero(start, marked_pages);
                    return Err(AddressSpaceError::Overlap);
                }
                // SAFETY: as above.
                unsafe { store_pte(entry_ptr, marker) };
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
                let entry = unsafe { load_pte(entry_ptr) };
                if entry & PTE_VALID != 0 && entry & PTE_COW == 0 {
                    pages += 1;
                }
            }
        }
        pages * PAGE_SIZE as u64
    }

    /// Lock-free resolution of a page fault on a demand-zero leaf.
    pub(crate) fn resolve_demand_zero_fault(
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
        // the address space lives to an aligned entry.
        let leaf = unsafe { AtomicU64::from_ptr(entry_ptr) };
        let mut raw = leaf.load(Ordering::Acquire);
        if !is_demand_zero_entry(raw) {
            return Ok(false);
        }
        if raw & access.permission() == 0 {
            return Ok(false);
        }

        let phys = self.alloc_user_frame()?;
        let ppn = (phys as u64) >> PAGE_SHIFT;
        let mut icache_fenced = false;
        if raw & PTE_EXECUTE != 0 {
            crate::fence_instruction_streams();
            icache_fenced = true;
        }

        loop {
            let perms = raw & PTE_LEAF_MASK;
            let valid = (ppn << PTE_PPN_SHIFT) | perms | PTE_VALID | PTE_ACCESSED | PTE_DIRTY;
            match leaf.compare_exchange(raw, valid, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    fence_local_page(page_va.raw());
                    return Ok(true);
                }
                Err(observed) => {
                    if is_demand_zero_entry(observed) {
                        if observed & access.permission() == 0 {
                            self.dealloc_user_phys(phys);
                            return Ok(false);
                        }
                        if observed & PTE_EXECUTE != 0 && !icache_fenced {
                            crate::fence_instruction_streams();
                            icache_fenced = true;
                        }
                        raw = observed;
                        continue;
                    }
                    self.dealloc_user_phys(phys);
                    if observed & PTE_VALID != 0 {
                        fence_local_page(page_va.raw());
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
        // SAFETY: `entry_ptr` points to a live leaf PTE and the caller holds
        // the reservation lock.
        let leaf = unsafe { AtomicU64::from_ptr(entry_ptr) };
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
    ///
    /// A swapped-out page carries no resident frame: its flags live in the
    /// reservation tracker's swap entry, which `record_protect` updates so
    /// swap-in reinstates it with the new permissions. Demand-zero leaves have
    /// their stored permission bits updated atomically without flushing the TLB.
    fn protect_4k_no_flush(
        &self,
        virt: usize,
        flags: u64,
    ) -> Result<ProtectLeaf, AddressSpaceError> {
        let entry_ptr = self
            .leaf_entry(virt)
            .ok_or(AddressSpaceError::NotCommitted)?;
        // SAFETY: `entry_ptr` points to a live leaf PTE and the caller holds
        // the reservation lock.
        let leaf = unsafe { AtomicU64::from_ptr(entry_ptr) };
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
            let ppn = old_entry >> PTE_PPN_SHIFT;
            let effective_flags = if old_entry & PTE_COW != 0 {
                (flags & !PTE_WRITE) | PTE_COW
            } else {
                flags
            };
            let updated =
                (ppn << PTE_PPN_SHIFT) | effective_flags | PTE_VALID | PTE_ACCESSED | PTE_DIRTY;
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
        // SAFETY: `entry_ptr` points to a live leaf PTE and the caller holds
        // the reservation lock.
        let old_entry = unsafe { load_pte(entry_ptr) };
        if old_entry & PTE_VALID == 0 {
            return Err(AddressSpaceError::NotCommitted);
        }
        // SAFETY: `entry_ptr` points to a live leaf PTE and the reservation
        // lock is held; release ordering publishes any frame copy before the
        // new leaf entry.
        unsafe {
            store_pte(entry_ptr, new_entry);
        }
        Ok(old_entry)
    }

    fn translate_4k(&self, virt: usize) -> Option<(usize, u64)> {
        let entry_ptr = self.leaf_entry(virt)?;
        // SAFETY: `entry_ptr` points to a live leaf PTE; acquire ordering pairs
        // with `store_pte` (including concurrent `commit_demand_page`).
        let entry = unsafe { load_pte(entry_ptr) };
        if entry & PTE_VALID == 0 {
            return None;
        }
        if entry & PTE_LEAF_MASK == 0 {
            // Pointer to next table (shouldn't happen at the leaf level).
            return None;
        }
        Some((entry_phys(entry), entry))
    }

    fn alloc_user_frame(&self) -> Result<usize, AddressSpaceError> {
        let raw = allocate_user_frame_zeroed_on(crate::current_hart_id())
            .map_err(|_| AddressSpaceError::OutOfFrames)?;
        Ok(hhdm_virt_to_phys(raw.as_ptr() as usize))
    }

    /// A replacement for the frame at `old_phys`, from the node that
    /// frame is on: a relocation that moved the page to another node
    /// would undo its placement. Not zeroed, because the caller copies
    /// the whole page over it.
    fn alloc_relocation_frame(&self, old_phys: usize) -> Result<usize, AddressSpaceError> {
        let old = NonNull::new(phys_to_virt(old_phys) as *mut u8)
            .unwrap_or_else(|| panic!("RISC-V relocation source is a null frame"));
        let raw = allocate_user_frame_uninit_on_node(user_frame_node(old))
            .map_err(|_| AddressSpaceError::OutOfFrames)?;
        Ok(hhdm_virt_to_phys(raw.as_ptr() as usize))
    }

    fn dealloc_user_phys(&self, phys: usize) {
        let ptr = NonNull::new(phys_to_virt(phys) as *mut u8)
            .unwrap_or_else(|| panic!("RISC-V user-frame dealloc received null pointer"));
        deallocate_user_frame_on(crate::current_hart_id(), ptr);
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
                    self.dealloc_user_phys(page.new_phys);
                }
                return Err(AddressSpaceError::NotCommitted);
            };
            // SAFETY: `leaf_entry` walked live tables under `state`.
            let old_entry = unsafe { load_pte(entry_ptr) };
            if is_demand_zero_entry(old_entry) {
                continue;
            }
            if old_entry & PTE_VALID == 0 || old_entry & PTE_LEAF_MASK == 0 {
                for page in pages {
                    self.dealloc_user_phys(page.new_phys);
                }
                return Err(AddressSpaceError::NotCommitted);
            }
            if old_entry & PTE_COW != 0 {
                continue;
            }
            let old_phys = entry_phys(old_entry);
            let new_phys = match self.alloc_relocation_frame(old_phys) {
                Ok(phys) => phys,
                Err(error) => {
                    for page in pages {
                        self.dealloc_user_phys(page.new_phys);
                    }
                    return Err(error);
                }
            };
            // SAFETY: `old_phys` is the committed frame from `translate_4k` and
            // `new_phys` is a freshly allocated disjoint `PAGE_SIZE` frame, both
            // directly addressable through the higher-half direct map.
            unsafe {
                ptr::copy_nonoverlapping(
                    phys_to_virt(old_phys) as *const u8,
                    phys_to_virt(new_phys) as *mut u8,
                    PAGE_SIZE,
                );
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
        // The pages this restored were briefly mapped to the replacement
        // frames, so those frames are not free to reuse until every hart has
        // dropped the translation (AGENTS §3.4).
        if let Some(first) = pages.first() {
            flush_tlb_pages(first.virt, pages.len());
        }
        for page in pages {
            self.dealloc_user_phys(page.new_phys);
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
                    let leaf = unsafe { AtomicU64::from_ptr(entry_ptr) };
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
                            let ppn = raw >> PTE_PPN_SHIFT;
                            let restored = (ppn << PTE_PPN_SHIFT)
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
            flush_tlb_pages(first, (last_present - first) / PAGE_SIZE + 1);
        }
    }

    /// Unmap every page of `virt`, shooting down only materialized present
    /// pages before their frames go back to the user-memory pool.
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
            fence_local_page(page);
        }
        let first = batch[0].0;
        let last = batch[batch.len() - 1].0;
        crate::lifecycle::remote_sfence_vma(first, last - first + PAGE_SIZE);
        for &(_, entry) in batch {
            if entry & PTE_COW == 0 {
                self.dealloc_user_phys(entry_phys(entry));
            }
        }
    }

    /// Decommit only the parts of `range` that are actually committed.
    ///
    /// The runtime resets a pooled slot by asking for a range whose
    /// committed extent it does not track precisely, so a whole-range
    /// decommit would fail on the first uncommitted page. Coalescing
    /// also keeps the shootdown count proportional to the number of
    /// committed sub-ranges rather than to the number of pages.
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
    /// is valid. Nothing is changed.
    fn present_leaf_ptrs(&self, virt: VirtRange) -> Result<Vec<*mut u64>, AddressSpaceError> {
        let mut leaves = Vec::with_capacity(virt.byte_len / PAGE_SIZE);
        for offset in (0..virt.byte_len).step_by(PAGE_SIZE) {
            let leaf = self
                .leaf_entry(virt.start.raw() + offset)
                .ok_or(AddressSpaceError::NotCommitted)?;
            // SAFETY: the pointer came from a walk of live tables, and
            // the caller holds the reservation lock.
            if unsafe { load_pte(leaf) } & PTE_VALID == 0 {
                return Err(AddressSpaceError::NotCommitted);
            }
            leaves.push(leaf);
        }
        Ok(leaves)
    }

    /// The leaf pointer of every page of `virt`, when every one of them
    /// is valid, a swap entry, or a demand-zero marker. Nothing is changed.
    fn substitutable_leaf_ptrs(&self, virt: VirtRange) -> Result<Vec<*mut u64>, AddressSpaceError> {
        let mut leaves = Vec::with_capacity(virt.byte_len / PAGE_SIZE);
        for offset in (0..virt.byte_len).step_by(PAGE_SIZE) {
            let leaf = self
                .leaf_entry(virt.start.raw() + offset)
                .ok_or(AddressSpaceError::NotCommitted)?;
            // SAFETY: the pointer came from a walk of live tables, and
            // the caller holds the reservation lock.
            let entry = unsafe { load_pte(leaf) };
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

    /// Drop the leaves of a substituted range, freeing no frame, and
    /// shoot the range down on every hart before returning.
    ///
    /// The frames behind a substitution belong to the run's owner or to a
    /// device. Pages with no valid leaf are left alone.
    fn drop_substituted_leaves(&self, virt: VirtRange) {
        let mut dropped = false;
        for offset in (0..virt.byte_len).step_by(PAGE_SIZE) {
            dropped |= matches!(
                self.unmap_4k_no_flush(virt.start.raw() + offset),
                Ok(UnmapLeaf::Present(_))
            );
        }
        if dropped {
            flush_tlb_pages(virt.start.raw(), virt.byte_len / PAGE_SIZE);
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
    /// rewrite and the shootdown, to the bookkeeping. Each leaf goes from
    /// one valid entry (or a swap entry) to another in one store, so a hart
    /// racing the call reads the old page or the new one, and the old
    /// frames are freed only after the range fence has returned on every
    /// hart.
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
        for (index, leaf) in leaves.into_iter().enumerate() {
            let ppn = ((physical + index * PAGE_SIZE) as u64) >> PAGE_SHIFT;
            let new_entry =
                (ppn << PTE_PPN_SHIFT) | pte_flags | PTE_VALID | PTE_ACCESSED | PTE_DIRTY;
            // SAFETY: `leaf` came from `substitutable_leaf_ptrs` and the caller
            // holds the reservation lock. Atomic swap prevents a racing
            // demand-zero fault from slipping a frame into the slot.
            let old_entry = unsafe { AtomicU64::from_ptr(leaf) }.swap(new_entry, Ordering::AcqRel);
            // A swapped-out or untouched demand-zero page's leaf holds no
            // frame, and a CoW leaf's frame belongs to `cow_images`.
            if old_entry & PTE_VALID != 0 {
                had_valid = true;
                if old_entry & PTE_COW == 0 {
                    replaced.push(old_entry);
                }
            }
        }
        if had_valid {
            flush_tlb_pages(virt.start.raw(), virt.byte_len / PAGE_SIZE);
        } else {
            for offset in (0..virt.byte_len).step_by(PAGE_SIZE) {
                fence_local_page(virt.start.raw() + offset);
            }
        }
        for entry in replaced {
            self.dealloc_user_phys(entry_phys(entry));
        }
        let substituted = state.reservations.record_substitute(virt)?;
        // The swapped-out pages' leaves are already the substitution's,
        // which `discard` leaves alone; it only queues their tokens.
        self.swap.discard(self, substituted.swapped);
        let retired = state
            .cow_images
            .release_mapped_pages(&substituted.cow_pages);
        drop(state);
        self.free_cow_batches(retired);
        Ok(())
    }

    /// Give `range` `flags`, committing the parts of it that are not
    /// committed yet and re-protecting the parts that are.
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
        let owner = current_user_memory_owner(crate::current_hart_id());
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
        // the runtime asked for fresh anonymous memory here. Clearing the
        // leaf is what `map_4k_no_flush` needs to see, and the extent
        // behind the token still has to be given back.
        self.swap.discard(self, state.take_swap_entries_in(virt));

        let mut mapped_pages = 0;
        for offset in (0..virt.byte_len).step_by(PAGE_SIZE) {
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
        flush_tlb_pages(virt.start.raw(), mapped_pages);

        // Attributed to whoever the hart is committing for: the swap
        // policy's ageing pass and the OOM killer both walk an owner's
        // committed regions.
        let owner = current_user_memory_owner(crate::current_hart_id());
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
            flush_tlb_pages(first, (last_present - first) / PAGE_SIZE + 1);
        }
        state.record_protect(virt, flags)?;
        Ok(())
    }
}

/// The Sv48 leaf encoding swap works through.
///
/// A swap entry is an invalid leaf (V clear, so the hardware ignores every
/// other bit) with [`PTE_SWAP`] set and the token in the PPN field.
///
/// # Ageing
///
/// The A bit is the ageing source. A hart with Svadu sets it atomically
/// in the walk; a hart with Svade faults on a leaf whose A is clear, and
/// [`RiscvUserAddressSpace::resolve_spurious_fault`] sets it with a
/// compare-exchange. [`Self::test_and_clear_accessed`] clears it with an
/// atomic AND and [`Self::accessed_cleared`] flushes this hart's TLB once
/// per batch.
impl SwapLeafFormat for RiscvUserAddressSpace {
    fn swapped_token(&self, addr: VirtAddr) -> Option<SwapToken> {
        let virt = addr.page_floor().raw();
        // Checked before any walk: the kernel's identity map is one
        // root-level leaf, which `leaf_entry` refuses to walk through.
        if !(USER_VA_BASE..USER_VA_END).contains(&virt) {
            return None;
        }
        let entry_ptr = self.leaf_entry(virt)?;
        // SAFETY: `leaf_entry` walked live tables to an aligned entry.
        let entry = unsafe { load_pte(entry_ptr) };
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
        // SAFETY: `leaf_entry` walked live tables, and the caller holds
        // the reservation lock, which serialises every software write to
        // the leaf. Hardware may still set A and D concurrently; the leaf
        // is replaced outright, so nothing it did survives.
        let old_entry = unsafe { load_pte(entry_ptr) };
        if old_entry & PTE_VALID == 0 {
            return Err(AddressSpaceError::NotCommitted);
        }
        if old_entry & PTE_COW != 0 {
            return Err(AddressSpaceError::Substituted);
        }
        // SAFETY: as above. `SwapSpace` calls `detached` once per contiguous
        // run, executing local `sfence.vma` and the remote SBI range fence
        // before any detached frame is read or freed.
        unsafe {
            store_pte(entry_ptr, swap_entry(token));
        }
        Ok(NonNull::new(phys_to_virt(entry_phys(old_entry)) as *mut u8)
            .unwrap_or_else(|| panic!("RISC-V swap-out found a null HHDM pointer for a frame")))
    }

    fn detached(&self, start: VirtAddr, pages: usize) {
        flush_tlb_pages(start.raw(), pages);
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
        // SAFETY: `leaf_entry` walked live tables, and the leaf is written
        // only under the reservation lock the caller holds.
        let current = unsafe { load_pte(entry_ptr) };
        if swap_entry_token(current) != Some(expected) {
            return Err(AddressSpaceError::NotSwapped);
        }
        let phys = hhdm_virt_to_phys(frame.as_ptr() as usize);
        let ppn = (phys as u64) >> PAGE_SHIFT;
        // The caller filled the frame with data stores, and RISC-V orders
        // those before an instruction fetch only through `fence.i` on the
        // fetching hart. An instance owns the memory its code occupies for
        // its whole turn, host calls included, so an executable page can
        // have been evicted; fence every hart's instruction stream before
        // the leaf exposes the page to any of them (#802).
        if flags.contains(PageFlags::EXECUTE) {
            crate::fence_instruction_streams();
        }
        // SAFETY: as above. The release orders the frame's contents,
        // filled by the caller, before the leaf that exposes them.
        unsafe {
            store_pte(
                entry_ptr,
                (ppn << PTE_PPN_SHIFT) | pte_flags | PTE_VALID | PTE_ACCESSED | PTE_DIRTY,
            );
        }
        // No remote fence: any hart may hold a stale invalid entry for
        // this page, speculative walks included, but a hart that does
        // faults on it, and `resolve_spurious_fault` fences that hart,
        // whichever it is. The fence here covers this hart.
        fence_local_page(addr.raw());
        Ok(())
    }

    fn clear_swapped(&self, addr: VirtAddr) {
        let Some(entry_ptr) = self.leaf_entry(addr.raw()) else {
            return;
        };
        // SAFETY: as in `attach`.
        let entry = unsafe { load_pte(entry_ptr) };
        if swap_entry_token(entry).is_none() {
            return;
        }
        // SAFETY: as above.
        unsafe {
            store_pte(entry_ptr, 0);
        }
    }

    fn test_and_clear_accessed(&self, addr: VirtAddr) -> Option<PageAge> {
        let entry_ptr = self.leaf_entry(addr.raw())?;
        // SAFETY: as in `attach`.
        let entry = unsafe { load_pte(entry_ptr) };
        if entry & PTE_VALID == 0 || entry & PTE_COW != 0 {
            return None;
        }
        // The leaf is valid and only this lock's holder makes one invalid,
        // so clearing the bit by an atomic AND cannot touch a swap
        // entry's token bits; it can race hardware updates and the fault
        // entry's compare-exchange, which the AND does not lose.
        // SAFETY: as above; the entry is aligned.
        let atomic = unsafe { AtomicU64::from_ptr(entry_ptr) };
        let previous = atomic.fetch_and(!PTE_ACCESSED, Ordering::AcqRel);
        Some(if previous & PTE_ACCESSED != 0 {
            PageAge::Hot
        } else {
            PageAge::Cold
        })
    }

    fn accessed_cleared(&self, _start: VirtAddr, _pages: usize) {
        // Clearing A narrows no permission, so no shootdown is due, but
        // every address-space mutation invalidates the local TLB: a stale
        // entry with A set would keep the hart from setting it again, and
        // the next scan would read a touched page as cold. One full fence
        // per batch, which is why the caller batches.
        fence_local_all();
    }
}

impl AddressSpace for RiscvUserAddressSpace {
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
        // First, so a committed region that fails to unmap below cannot
        // strand the swapped pages' tokens: their leaves are separate.
        self.swap.discard(self, released.swapped);
        for region in &released.committed {
            if region.substituted {
                self.drop_substituted_leaves(region.range);
            } else {
                self.decommit_mapped_range(region.range)?;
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
        // The unmap pass skips every page that has no pool frame to give
        // back: a substituted part, whose frames are not the pool's, and a
        // swapped page, whose leaf `discard` clears. An invalid leaf
        // anywhere else is still refused.
        let mut frameless = removed.substituted.clone();
        frameless.extend(
            removed
                .swapped
                .iter()
                .map(|entry| VirtRange::new(entry.addr, PAGE_SIZE)),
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

    /// One allocation out of the user pool, taken on the executing hart.
    /// One allocation, so the run is contiguous by construction: the
    /// buddy allocator has no way to answer a single request with two
    /// blocks. Zeroed, because a device sees this memory before its
    /// driver writes a descriptor into it. No translation changes, so no
    /// lock and no shootdown.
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
        // User-pool runs live in the higher-half direct map; subtract the
        // direct-map offset to obtain the physical range.
        let raw = allocate_user_run_zeroed_on(crate::current_hart_id(), layout)
            .map_err(|_| AddressSpaceError::OutOfFrames)?;
        let phys = hhdm_virt_to_phys(raw.as_ptr() as usize);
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

    /// Ordinary memory attributes from `flags`. The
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
            || !(physical.start as usize).is_multiple_of(PAGE_SIZE)
        {
            return Err(AddressSpaceError::Misaligned);
        }
        let pte_flags = page_flags_to_pte(flags)?;
        self.substitute_leaves(virt, physical.start as usize, pte_flags)
    }

    /// The region's own attributes, from [`Self::device_pte`]: on this backend
    /// that is only its permissions, the memory type being a property of
    /// the physical address. The reservation lock is held across the
    /// rewrite: see [`Self::substitute_leaves`].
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
        for ((leaf, phys), pte_flags) in leaves.into_iter().zip(fresh).zip(page_flags) {
            let ppn = (phys as u64) >> PAGE_SHIFT;
            // SAFETY: `leaf` came from `present_leaf_ptrs`, the reservation
            // lock is held, and release ordering publishes the zeroed user
            // frame before installing its leaf entry.
            unsafe {
                store_pte(
                    leaf,
                    (ppn << PTE_PPN_SHIFT) | pte_flags | PTE_VALID | PTE_ACCESSED | PTE_DIRTY,
                );
            }
        }
        // What was shown here is not ours to free; the fence is so that
        // no hart keeps reading it through the old leaf.
        flush_tlb_pages(virt.start.raw(), virt.byte_len / PAGE_SIZE);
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
        // `MemoryOwner::NONE` on purpose. Residency accounting and the
        // swap aging pass both key on a real owner, and neither may see
        // this region: its pages are not resident until something faults
        // on them, and ageing one would offer the policy the very stack
        // its fault handler is standing on.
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
            .leaf_entry(virt)
            .ok_or(AddressSpaceError::NotDemandCommit)?;
        // SAFETY: the walk above ran through live tables, and the leaf
        // it names belongs to a prepared demand-commit region, which
        // only the fiber running on it ever faults on. The pool frame's
        // pointer lives in the higher-half direct map.
        let entry = unsafe { load_pte(entry_ptr) };
        if entry & PTE_VALID != 0 {
            return Err(AddressSpaceError::Overlap);
        }
        let phys = hhdm_virt_to_phys(frame.as_ptr() as usize);
        let ppn = (phys as u64) >> PAGE_SHIFT;
        // SAFETY: as above; the release store publishes a complete leaf after
        // the frame's zeroing.
        unsafe {
            store_pte(
                entry_ptr,
                (ppn << PTE_PPN_SHIFT) | pte_flags | PTE_VALID | PTE_ACCESSED | PTE_DIRTY,
            );
        }
        // A local fence and no remote one: the entry went from invalid
        // to valid, and RISC-V allows an implementation to have cached
        // the invalid entry on the hart that walked it — which is this
        // one, the one that just faulted. No other hart has looked at
        // this page, because no other hart runs this fiber.
        fence_local_page(virt);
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
        // A substitution has no pool frames to copy and free.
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
        // Every entry now points at its new frame; the old frames stay
        // out of the pool until no hart can still translate to them.
        if !pages.is_empty() {
            flush_tlb_pages(virt.start.raw(), virt.byte_len / PAGE_SIZE);
        }
        for page in &pages {
            self.dealloc_user_phys(page.old_phys);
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
            let raw = match allocate_user_frame_uninit_on(crate::current_hart_id()) {
                Ok(raw) => raw,
                Err(_) => {
                    for frame in frames {
                        self.dealloc_user_phys(frame.phys_addr());
                    }
                    return Err(AddressSpaceError::OutOfFrames);
                }
            };
            // SAFETY: `raw` is a freshly allocated exclusive `PAGE_SIZE` frame
            // in the higher-half direct map, disjoint from `chunk`.
            unsafe {
                ptr::copy_nonoverlapping(chunk.as_ptr(), raw.as_ptr(), PAGE_SIZE);
            }
            let phys = hhdm_virt_to_phys(raw.as_ptr() as usize);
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
            leaves.push(self.ensure_leaf_entry(virt.start.raw() + offset));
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
            // SAFETY: `ensure_leaf_entry` returned a live leaf PTE and `state`
            // is held. Atomic swap prevents a racing demand-zero fault from
            // slipping a frame into a slot being replaced by a CoW leaf.
            let old = unsafe { AtomicU64::from_ptr(leaf) }.swap(new_entry, Ordering::AcqRel);
            if old & PTE_VALID != 0 {
                had_valid = true;
                if old & PTE_COW == 0 {
                    old_private.push(entry_phys(old));
                }
            }
        }
        if had_valid {
            flush_tlb_pages(virt.start.raw(), page_count);
        } else {
            for offset in (0..virt.byte_len).step_by(PAGE_SIZE) {
                fence_local_page(virt.start.raw() + offset);
            }
        }

        state.cow_images.add_mapped_pages(image, page_count);
        let owner = current_user_memory_owner(crate::current_hart_id());
        let replaced = state
            .reservations
            .record_cow_map(virt, flags, owner, image)?;
        self.swap.discard(self, replaced.swapped);
        let retired = state
            .cow_images
            .release_mapped_pages(&replaced.displaced_cow_pages);
        drop(state);

        for phys in old_private {
            self.dealloc_user_phys(phys);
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
        let old = unsafe { load_pte(leaf) };
        if old & PTE_VALID == 0 {
            return Ok(false);
        }
        if old & PTE_COW == 0 {
            if old & PTE_WRITE != 0 {
                flush_tlb_pages(page_va.raw(), 1);
                return Ok(true);
            }
            return Ok(false);
        }
        if region.cow_image.is_none() {
            return Ok(false);
        }

        let src_phys = entry_phys(old);
        let dst_phys = self.alloc_relocation_frame(src_phys)?;
        // SAFETY: `src_phys` is a live shared image frame kept alive under
        // `state` and `dst_phys` is a freshly allocated exclusive frame, both
        // reachable through the higher-half direct map.
        unsafe {
            ptr::copy_nonoverlapping(
                phys_to_virt(src_phys) as *const u8,
                phys_to_virt(dst_phys) as *mut u8,
                PAGE_SIZE,
            );
        }
        let pte_flags = page_flags_to_pte(region.flags)?;
        let ppn = (dst_phys as u64) >> PAGE_SHIFT;
        if region.flags.contains(PageFlags::EXECUTE) {
            crate::fence_instruction_streams();
        }
        // SAFETY: `leaf` is a live leaf PTE, `state` is held, and release
        // ordering publishes the copied bytes before making the page writable.
        unsafe {
            store_pte(
                leaf,
                (ppn << PTE_PPN_SHIFT) | pte_flags | PTE_VALID | PTE_ACCESSED | PTE_DIRTY,
            );
        }
        flush_tlb_pages(page_va.raw(), 1);

        let image = state.reservations.record_cow_break(page_va)?;
        let retired = state.cow_images.release_mapped_pages(&[(image, 1)]);
        drop(state);
        self.free_cow_batches(retired);
        Ok(true)
    }
}

impl InstalledAddressSpace for RiscvUserAddressSpace {
    fn installed() -> &'static Self {
        user_as()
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

/// The kernel's view of how much of the user pool each instance holds.
static RISCV_RESIDENCY_HOOKS: ResidencyVmHooks = residency_vm_hooks::<RiscvUserAddressSpace>();

/// The kernel's view of this backend's swap surface. Its clock is the
/// `time` CSR, the counter `RiscvCpu::now` reads.
static RISCV_SWAP_HOOKS: SwapVmHooks =
    swap_vm_hooks::<RiscvUserAddressSpace>(riscv::register::time::read64);

/// Drops every translation this hart has cached, leaf and non-leaf.
fn fence_local_all() {
    // SAFETY: `sfence.vma` with both operands zero is a supervisor-legal
    // local fence.
    unsafe {
        core::arch::asm!("sfence.vma zero, zero", options(nostack, preserves_flags));
    }
}

/// Drops this hart's cached translation of the page at `virt`.
///
/// A hart may cache a leaf while it is invalid, so a leaf that becomes
/// valid needs this on every hart that could have looked at it; the
/// callers say which hart that is.
fn fence_local_page(virt: usize) {
    // SAFETY: `sfence.vma` with a virtual address operand is a
    // supervisor-legal local fence.
    unsafe {
        core::arch::asm!(
            "sfence.vma {addr}, zero",
            addr = in(reg) virt,
            options(nostack, preserves_flags),
        );
    }
}

/// Invalidate `pages` translations starting at `start` on this hart and
/// on every other hart in the system.
///
/// The local `sfence.vma` walk covers this hart; remote harts are
/// reached with a single SBI range fence, which returns once every
/// target hart has completed it. Callers issue every page-table write
/// first and release no frame until this returns (AGENTS §3.4).
fn flush_tlb_pages(start: usize, pages: usize) {
    if pages == 0 {
        return;
    }
    for page in 0..pages {
        let virt = start + page * PAGE_SIZE;
        // SAFETY: `sfence.vma` with a virtual address operand is a
        // supervisor-legal local TLB invalidation for `virt`.
        unsafe {
            core::arch::asm!(
                "sfence.vma {addr}, zero",
                addr = in(reg) virt,
                options(nostack, preserves_flags),
            );
        }
    }
    let byte_len = pages * PAGE_SIZE;
    crate::lifecycle::remote_sfence_vma(start, byte_len);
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
    // Write without read is a reserved Sv48 leaf encoding (every access
    // through it faults, and the spurious-fault retry would loop on it), so
    // write implies read, as aarch64's read-write access permission does.
    if flags.contains(PageFlags::WRITE) {
        pte |= PTE_READ | PTE_WRITE;
    }
    if flags.contains(PageFlags::EXECUTE) {
        pte |= PTE_EXECUTE;
    }
    Ok(pte)
}

const _: () = {
    assert!(SV48_VA_BITS == PAGE_SHIFT + LEVEL_BITS * LEVELS as u32);
    assert!(SV48_PA_BITS == 56);
    assert!(KERNEL_IDENTITY_BYTES == 512 * GIB);
    // The user window must not share a root-level entry with the
    // identity map's 512 GiB leaf, and must be a whole number of them
    // so the walk never has to split that leaf.
    assert!(USER_VA_BASE >= KERNEL_IDENTITY_BYTES);
    assert!(USER_VA_BASE.is_multiple_of(KERNEL_IDENTITY_BYTES));
    assert!(USER_VA_END > USER_VA_BASE);
    assert!(USER_VA_END.is_multiple_of(KERNEL_IDENTITY_BYTES));
    // Sv48 sign-extends bit 47, so a window in the lower half has to
    // stay clear of it to remain canonical.
    assert!(USER_VA_END <= 1 << (SV48_VA_BITS - 1));
    // The runtime pre-reserves 4 GiB plus a 32 MiB guard per pooled
    // linear-memory slot, a thousand slots per engine, and the kernel
    // builds one engine for system components and one for launched
    // programs. The window has to hold both.
    assert!(USER_VA_END - USER_VA_BASE >= 2 * 1000 * (4 * GIB + 32 * (1 << 20)));
};

/// The swap entry's encoding, proved at compile time: this crate has no
/// host test target, so `check-target` is what evaluates these.
const _: () = {
    assert!(PTE_SWAP & PTE_COW == 0);
    let (Some(one), Some(largest)) = (SwapToken::new(1), SwapToken::new(u32::MAX)) else {
        panic!("1 and u32::MAX are valid swap tokens");
    };
    // Round trips, at both ends of the token range.
    match swap_entry_token(swap_entry(one)) {
        Some(token) => assert!(token.raw() == 1),
        None => panic!("token 1 does not survive the swap entry encoding"),
    }
    match swap_entry_token(swap_entry(largest)) {
        Some(token) => assert!(token.raw() == u32::MAX),
        None => panic!("the largest token does not survive the swap entry encoding"),
    }
    // V is clear, the marker is set, and the only other bits are the PPN
    // field's 32 token bits: flag bits 1..=8 and everything from bit 42 up
    // stay zero.
    assert!(swap_entry(one) & PTE_VALID == 0);
    assert!(swap_entry(largest) & ((1 << PTE_PPN_SHIFT) - 1) == PTE_SWAP);
    assert!(swap_entry(largest) >> (PTE_PPN_SHIFT + SwapToken::BITS) == 0);
    // What is not a swap entry decodes to nothing: an empty entry, a
    // valid leaf (with or without the marker bit), a CoW bit alone, and a
    // marker with no token behind it.
    assert!(swap_entry_token(0).is_none());
    assert!(swap_entry_token(swap_entry(one) | PTE_VALID).is_none());
    assert!(
        swap_entry_token(PTE_VALID | PTE_READ | PTE_WRITE | PTE_ACCESSED | PTE_DIRTY).is_none()
    );
    assert!(swap_entry_token(PTE_COW | (1 << PTE_PPN_SHIFT)).is_none());
    assert!(swap_entry_token(PTE_SWAP).is_none());
    // A token never decodes from bits above the 32 the encoding writes.
    assert!(swap_entry_token(PTE_SWAP | (1 << (PTE_PPN_SHIFT + SwapToken::BITS))).is_none());
    // Demand-zero markers stay disjoint from valid leaves and swap entries.
    assert!(PTE_DEMAND_ZERO & PTE_FLAGS_MASK == 0);
    assert!(PTE_DEMAND_ZERO & (((1u64 << 44) - 1) << PTE_PPN_SHIFT) == 0);
    let dz = demand_zero_entry(PTE_READ | PTE_WRITE);
    assert!(is_demand_zero_entry(dz));
    assert!(dz & PTE_VALID == 0);
    assert!(swap_entry_token(dz).is_none());
    assert!(!is_demand_zero_entry(swap_entry(one)));
    assert!(!is_demand_zero_entry(0));
};

/// Register the boot-time `RiscvUserAddressSpace` as the active
/// runtime custom-virtual-memory backend. Must be called once on
/// the bootstrap hart, after `install_kernel_paging`, before any
/// runtime engine is constructed.
pub fn install_runtime_memory_hooks() {
    runtime_memory::install_hooks(&RISCV_VMM_HOOKS);
    helios_kernel::install_swap_hooks(&RISCV_SWAP_HOOKS);
    install_residency_hooks(&RISCV_RESIDENCY_HOOKS);
    install_fiber_stack_hooks(&RISCV_FIBER_STACK_HOOKS);
}

/// The arena's address-space surface for this backend.
///
/// Separate from [`RISCV_VMM_HOOKS`] because it is a different contract:
/// that one answers the runtime's C mmap ABI, this one is the typed
/// route the kernel's fiber-stack arena takes to the same address space,
/// and one of its entries runs in trap context where the other's may
/// not.
static RISCV_FIBER_STACK_HOOKS: FiberStackVmHooks =
    FiberStackVmHooks::for_address_space::<RiscvUserAddressSpace>(AllocationTagHooks::NONE);

fn user_as() -> &'static RiscvUserAddressSpace {
    user_address_space().expect("RiscvUserAddressSpace accessed before adopt_limine_paging")
}

/// Runtime custom-virtual-memory hook table for the riscv backend.
/// Address-space mutations and copy-on-write memory images route through the
/// singleton `RiscvUserAddressSpace`.
pub static RISCV_VMM_HOOKS: RuntimeMemoryHooks =
    runtime_memory::runtime_memory_hooks::<RiscvUserAddressSpace>();

/// Lock-free classification of a store page fault in the user address space.
pub(crate) fn classify_write_fault(addr: usize) -> WriteFaultAction {
    let Some(space) = USER_AS.get() else {
        return WriteFaultAction::Unhandled;
    };
    space.classify_write_fault(VirtAddr::new(addr))
}

/// Flushes this hart's local TLB entry for the page containing `addr`.
pub(crate) fn invalidate_local_page(addr: usize) {
    let virt = addr & !(PAGE_SIZE - 1);
    // SAFETY: `sfence.vma` with a virtual address operand is a supervisor-legal
    // local TLB invalidation.
    unsafe {
        core::arch::asm!(
            "sfence.vma {addr}, zero",
            addr = in(reg) virt,
            options(nostack, preserves_flags),
        );
    }
}

/// Resolves a copy-on-write store page fault in the user address space.
pub(crate) fn resolve_cow_fault(addr: usize) -> Result<bool, AddressSpaceError> {
    let Some(space) = USER_AS.get() else {
        return Ok(false);
    };
    space.resolve_cow_fault(VirtAddr::new(addr))
}
