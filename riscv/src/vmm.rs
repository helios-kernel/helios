//! Sv48 paging and the user virtual address space of the running RISC-V kernel.
//!
//! The address space itself — reservations, the reservation lock, and every
//! four-level Sv48 page-table walk — is
//! [`helios_riscv_vmm::RiscvUserAddressSpace`]. This module is the machine it
//! runs on: [`HhdmMachine`] adopts Limine's live Sv48 `satp` root table,
//! reaches physical memory through the higher-half direct map (HHDM), takes
//! table frames from the kernel heap and user frames from the user-memory pool,
//! and executes local `sfence.vma`, remote SBI `remote_sfence_vma`, and
//! instruction-stream fences. It also owns the bare-metal boot/hotplug helpers
//! (`adopt_limine_paging`, `activate_paging`, `build_restart_satp`,
//! `map_mmio_range`) and runtime hook tables.

extern crate alloc;

use alloc::alloc::{Layout, alloc_zeroed};
use core::cell::UnsafeCell;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicUsize, Ordering};

use helios_hal::vmm::{AddressSpace, AddressSpaceError, VirtAddr};
use helios_kernel::runtime_memory::{self, RuntimeMemoryHooks};
use helios_kernel::{
    AllocationTagHooks, FiberStackVmHooks, MemoryOwner, ResidencyVmHooks, SwapVmHooks,
    WriteFaultAction, allocate_user_frame_uninit_on, allocate_user_frame_uninit_on_node,
    allocate_user_frame_zeroed_on, allocate_user_run_zeroed_on, current_user_memory_owner,
    deallocate_user_frame_on, deallocate_user_run_on, install_fiber_stack_hooks,
    install_residency_hooks, residency_vm_hooks, swap_vm_hooks, user_frame_node,
};
pub use helios_riscv_vmm::FaultAccess;
use helios_riscv_vmm::{
    InstalledMachine, LEVEL_BITS, LEVELS, Machine, PAGE_SHIFT, PAGE_SIZE, PTE_ACCESSED, PTE_COUNT,
    PTE_DIRTY, PTE_EXECUTE, PTE_LEAF_MASK, PTE_PPN_SHIFT, PTE_READ, PTE_VALID, PTE_WRITE,
    PageTable, SATP_MODE_MASK, SATP_MODE_SV48, SATP_PPN_MASK, USER_VA_BASE, USER_VA_END,
    entry_phys, level_index, level_span,
};
use spin::{Mutex, Once};

/// The image's user address space: the shared Sv48 page-table logic over this
/// machine's direct map.
pub type RiscvUserAddressSpace = helios_riscv_vmm::RiscvUserAddressSpace<HhdmMachine>;

/// The running kernel's machine: Limine's adopted Sv48 root table, physical
/// memory at a fixed offset in the HHDM, the kernel heap and user pool as frame
/// sources, and RISC-V / SBI TLB and instruction-stream fences.
pub struct HhdmMachine {
    root_phys: usize,
}

impl HhdmMachine {
    fn user_frame_pointer(&self, phys: usize) -> NonNull<u8> {
        NonNull::new(self.frame_pointer(phys))
            .unwrap_or_else(|| panic!("RISC-V user frame {phys:#x} has a null HHDM pointer"))
    }
}

// SAFETY: the HHDM maps every byte of physical memory at
// `physical_memory_offset()`, so `table_pointer` and `frame_pointer` reach
// every live Sv48 table, kernel-heap frame, and user-pool frame;
// `allocate_table` returns a zeroed 4 KiB kernel-heap frame never reclaimed
// while the address space lives; and `physical_address` is the exact inverse
// of `frame_pointer`.
unsafe impl Machine for HhdmMachine {
    fn root_table(&self) -> usize {
        self.root_phys
    }

    fn allocate_table(&self) -> Option<usize> {
        let layout = Layout::from_size_align(PAGE_SIZE, PAGE_SIZE).ok()?;
        // SAFETY: `layout` has non-zero `PAGE_SIZE` size and alignment.
        let raw = unsafe { alloc_zeroed(layout) };
        let raw = NonNull::new(raw)?;
        self.physical_address(raw)
    }

    fn table_pointer(&self, phys: usize) -> *mut PageTable {
        phys_to_virt(phys) as *mut PageTable
    }

    fn frame_pointer(&self, phys: usize) -> *mut u8 {
        phys_to_virt(phys) as *mut u8
    }

    fn physical_address(&self, pointer: NonNull<u8>) -> Option<usize> {
        (pointer.as_ptr() as usize).checked_sub(physical_memory_offset())
    }

    fn allocate_frame(&self) -> Result<usize, AddressSpaceError> {
        let raw = allocate_user_frame_zeroed_on(crate::current_hart_id())
            .map_err(|_| AddressSpaceError::OutOfFrames)?;
        Ok(hhdm_virt_to_phys(raw.as_ptr() as usize))
    }

    fn allocate_frame_uninit(&self) -> Result<usize, AddressSpaceError> {
        let raw = allocate_user_frame_uninit_on(crate::current_hart_id())
            .map_err(|_| AddressSpaceError::OutOfFrames)?;
        Ok(hhdm_virt_to_phys(raw.as_ptr() as usize))
    }

    fn allocate_frame_beside(&self, phys: usize) -> Result<usize, AddressSpaceError> {
        let old = self.user_frame_pointer(phys);
        let raw = allocate_user_frame_uninit_on_node(user_frame_node(old))
            .map_err(|_| AddressSpaceError::OutOfFrames)?;
        Ok(hhdm_virt_to_phys(raw.as_ptr() as usize))
    }

    fn free_frame(&self, phys: usize) {
        deallocate_user_frame_on(crate::current_hart_id(), self.user_frame_pointer(phys));
    }

    fn allocate_run(&self, layout: Layout) -> Result<usize, AddressSpaceError> {
        let raw = allocate_user_run_zeroed_on(crate::current_hart_id(), layout)
            .map_err(|_| AddressSpaceError::OutOfFrames)?;
        Ok(hhdm_virt_to_phys(raw.as_ptr() as usize))
    }

    fn free_run(&self, phys: usize, layout: Layout) {
        deallocate_user_run_on(
            crate::current_hart_id(),
            self.user_frame_pointer(phys),
            layout,
        );
    }

    fn current_owner(&self) -> MemoryOwner {
        current_user_memory_owner(crate::current_hart_id())
    }

    fn fence_local_page(&self, virt: usize) {
        fence_local_page(virt);
    }

    fn fence_local_all(&self) {
        fence_local_all();
    }

    fn remote_sfence_vma(&self, start: usize, byte_len: usize) {
        crate::lifecycle::remote_sfence_vma(start, byte_len);
    }

    fn fence_instruction_streams(&self) {
        crate::fence_instruction_streams();
    }
}

impl InstalledMachine for HhdmMachine {
    fn installed() -> &'static RiscvUserAddressSpace {
        user_as()
    }
}

#[repr(align(4096))]
struct RestartRootTable(UnsafeCell<[u64; PTE_COUNT]>);

// SAFETY: `RESTART_ROOT_TABLE` is only mutated under `RESTART_TABLE_LOCK`
// before `sbi_rt::hart_start` publishes it to a restarting hart.
unsafe impl Sync for RestartRootTable {}

impl RestartRootTable {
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
static RESTART_ROOT_TABLE: RestartRootTable = RestartRootTable::new();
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

    let root_table = phys_to_virt(root_phys) as *mut PageTable;
    let first_user = level_index(USER_VA_BASE, LEVELS - 1);
    let last_user = level_index(USER_VA_END - 1, LEVELS - 1);
    for index in first_user..=last_user {
        // SAFETY: `root_table` is the active Sv48 root table mapped through
        // Limine's HHDM, and `index < PTE_COUNT`.
        let slot = unsafe { PageTable::slot_ptr(root_table, index) };
        // SAFETY: `slot` is an aligned `AtomicU64` entry of the live root table.
        let entry = unsafe { &*slot }.load(Ordering::Acquire);
        assert_eq!(
            entry & PTE_VALID,
            0,
            "Limine pre-populated Sv48 root entry {index} inside the user-VA window"
        );
    }

    USER_AS.call_once(|| RiscvUserAddressSpace::new(HhdmMachine { root_phys }))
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
    let live_root = phys_to_virt(root_phys) as *mut PageTable;
    // SAFETY: `RESTART_TABLE_LOCK` serializes writes to `RESTART_ROOT_TABLE`,
    // and no hart reads it until `sbi_rt::hart_start` publishes its `satp`.
    let restart_entries = unsafe { &mut *RESTART_ROOT_TABLE.entries_ptr() };
    for entry in restart_entries.iter_mut() {
        *entry = 0;
    }
    for (index, dst) in restart_entries.iter_mut().enumerate().skip(256) {
        // SAFETY: `live_root` is the active Sv48 root table mapped in HHDM and
        // `index < PTE_COUNT`.
        let slot = unsafe { PageTable::slot_ptr(live_root, index) };
        // SAFETY: `slot` is an aligned `AtomicU64` entry of the live root table.
        *dst = unsafe { &*slot }.load(Ordering::Acquire);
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
    let root_table = phys_to_virt(root_phys) as *mut PageTable;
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
            let entry_ptr = unsafe { PageTable::slot_ptr(table, index) };
            // SAFETY: `entry_ptr` is an aligned `AtomicU64` entry of a live table.
            let pte = unsafe { &*entry_ptr };
            let entry = pte.load(Ordering::Acquire);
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
                table = phys_to_virt(entry_phys(entry)) as *mut PageTable;
            } else {
                let layout = Layout::from_size_align(PAGE_SIZE, PAGE_SIZE)
                    .expect("Sv48 page-table layout is well-formed");
                // SAFETY: `layout` has non-zero `PAGE_SIZE` size and alignment.
                let raw = unsafe { alloc_zeroed(layout) };
                let raw = NonNull::new(raw).expect("Sv48 MMIO page-table allocation failed");
                let child_phys = hhdm_virt_to_phys(raw.as_ptr() as usize);
                let new_entry = (((child_phys as u64) >> PAGE_SHIFT) << PTE_PPN_SHIFT) | PTE_VALID;
                pte.store(new_entry, Ordering::Release);
                table = raw.as_ptr().cast::<PageTable>();
            }
        }
        if let Some(advance) = covered_span {
            cursor = cursor.saturating_add(advance);
            continue;
        }
        let leaf_index = level_index(virt, 0);
        // SAFETY: `table` is a live level-0 page table and `leaf_index < PTE_COUNT`.
        let leaf_ptr = unsafe { PageTable::slot_ptr(table, leaf_index) };
        // SAFETY: `leaf_ptr` is an aligned `AtomicU64` entry of a live table.
        let leaf = unsafe { &*leaf_ptr };
        let existing = leaf.load(Ordering::Acquire);
        if existing & PTE_VALID != 0 {
            assert!(
                entry_phys(existing) == cursor
                    && (existing & (PTE_READ | PTE_WRITE)) == (PTE_READ | PTE_WRITE),
                "Sv48 HHDM 4K leaf at {virt:#x} conflicts with MMIO physical address {cursor:#x}"
            );
        } else {
            let ppn = (cursor as u64) >> PAGE_SHIFT;
            leaf.store(
                (ppn << PTE_PPN_SHIFT)
                    | PTE_VALID
                    | PTE_READ
                    | PTE_WRITE
                    | PTE_ACCESSED
                    | PTE_DIRTY,
                Ordering::Release,
            );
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

/// Get the user address space registered at boot. Returns `None` before
/// [`adopt_limine_paging`] has run.
pub fn user_address_space() -> Option<&'static RiscvUserAddressSpace> {
    USER_AS.get()
}

/// Drops every translation this hart has cached, leaf and non-leaf.
fn fence_local_all() {
    // SAFETY: `sfence.vma` with both operands zero is a supervisor-legal local fence.
    unsafe {
        core::arch::asm!("sfence.vma zero, zero", options(nostack, preserves_flags));
    }
}

/// Drops this hart's cached translation of the page at `virt`.
fn fence_local_page(virt: usize) {
    // SAFETY: `sfence.vma` with a virtual address operand is a supervisor-legal local fence.
    unsafe {
        core::arch::asm!(
            "sfence.vma {addr}, zero",
            addr = in(reg) virt,
            options(nostack, preserves_flags),
        );
    }
}

/// Invalidate `pages` translations starting at `start` on this hart and every
/// other online hart.
fn flush_tlb_pages(start: usize, pages: usize) {
    if pages == 0 {
        return;
    }
    for page in 0..pages {
        fence_local_page(start + page * PAGE_SIZE);
    }
    crate::lifecycle::remote_sfence_vma(start, pages * PAGE_SIZE);
}

/// The kernel's view of how much of the user pool each instance holds.
static RISCV_RESIDENCY_HOOKS: ResidencyVmHooks = residency_vm_hooks::<RiscvUserAddressSpace>();

/// The kernel's view of this backend's swap surface.
static RISCV_SWAP_HOOKS: SwapVmHooks =
    swap_vm_hooks::<RiscvUserAddressSpace>(riscv::register::time::read64);

/// Register the boot-time `RiscvUserAddressSpace` as the active runtime
/// custom-virtual-memory backend.
pub fn install_runtime_memory_hooks() {
    runtime_memory::install_hooks(&RISCV_VMM_HOOKS);
    helios_kernel::install_swap_hooks(&RISCV_SWAP_HOOKS);
    install_residency_hooks(&RISCV_RESIDENCY_HOOKS);
    install_fiber_stack_hooks(&RISCV_FIBER_STACK_HOOKS);
}

/// The arena's address-space surface for this backend.
static RISCV_FIBER_STACK_HOOKS: FiberStackVmHooks =
    FiberStackVmHooks::for_address_space::<RiscvUserAddressSpace>(AllocationTagHooks::NONE);

fn user_as() -> &'static RiscvUserAddressSpace {
    user_address_space().expect("RiscvUserAddressSpace accessed before adopt_limine_paging")
}

/// Runtime custom-virtual-memory hook table for the riscv backend.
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
    if let Some(space) = USER_AS.get() {
        space.invalidate_local_page(VirtAddr::new(addr));
    }
}

/// Resolves a copy-on-write store page fault in the user address space.
pub(crate) fn resolve_cow_fault(addr: usize) -> Result<bool, AddressSpaceError> {
    let Some(space) = USER_AS.get() else {
        return Ok(false);
    };
    space.resolve_cow_fault(VirtAddr::new(addr))
}
