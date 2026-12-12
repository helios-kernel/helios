//! The AArch64 Stage-1 user virtual address space of the running kernel.
//!
//! The address space itself — reservations, the reservation lock, and every
//! four-level ARMv8-A translation-table walk — is
//! [`helios_aarch64_vmm::Aarch64UserAddressSpace`]. This module is the machine
//! it runs on: [`HhdmMachine`] reads `TTBR1_EL1`, reaches physical memory
//! through Limine's higher-half direct map (HHDM), takes table frames from the
//! kernel heap and user frames from the user-memory pool, reports `FEAT_BTI`
//! and `FEAT_MTE` runtime state, and executes ARMv8-A barriers and
//! inner-shareable TLB invalidations (`tlbi vaale1is`). It also installs the
//! singleton address space, runtime hooks, and bare-metal boot/ACPI helpers.

extern crate alloc;

use alloc::alloc::{Layout, alloc_zeroed};
use core::arch::asm;
use core::ptr::NonNull;

use helios_aarch64_vmm::{
    GP, InstalledMachine, Machine, PAGE, PAGE_ATTR_DEVICE_INDEX, PAGE_ATTR_INDEX_SHIFT,
    PAGE_ATTR_NORMAL_NC_INDEX, PAGE_ATTR_NORMAL_TAGGED_INDEX, PT_ADDR_MASK, PXN, PageTable,
    TABLE_DESCRIPTOR, TAGGED_HHDM_BASE, VALID,
};
use helios_hal::tagging::{AllocationTags, TaggedView};
use helios_hal::vmm::{AddressSpace, AddressSpaceError, VirtAddr};
use helios_kernel::runtime_memory::{self, RuntimeMemoryHooks};
use helios_kernel::{
    AllocationTagHooks, FiberStackVmHooks, MemoryOwner, ResidencyVmHooks, SwapVmHooks,
    WriteFaultAction, allocate_user_frame_uninit_on, allocate_user_frame_uninit_on_node,
    allocate_user_run_zeroed_on, current_user_memory_owner, deallocate_user_frame_on,
    deallocate_user_run_on, install_fiber_stack_hooks, install_residency_hooks, residency_vm_hooks,
    swap_vm_hooks, user_frame_node,
};
use spin::Once;

/// The image's user address space: the shared AArch64 page-table logic over
/// this machine's direct map.
pub type Aarch64UserAddressSpace = helios_aarch64_vmm::Aarch64UserAddressSpace<HhdmMachine>;

const _: () = {
    assert!(crate::PAGE_ATTR_INDEX_SHIFT == PAGE_ATTR_INDEX_SHIFT);
    assert!(crate::PAGE_ATTR_DEVICE_INDEX == PAGE_ATTR_DEVICE_INDEX);
    assert!(crate::PAGE_ATTR_NORMAL_NC_INDEX == PAGE_ATTR_NORMAL_NC_INDEX);
    assert!(crate::tagging::PAGE_ATTR_NORMAL_TAGGED_INDEX == PAGE_ATTR_NORMAL_TAGGED_INDEX);
};

/// The running kernel's machine: the tables `TTBR1_EL1` names, physical memory
/// at a fixed offset in the HHDM, the kernel heap and user pool as frame
/// sources, and ARMv8-A barriers / `tlbi` instructions.
pub struct HhdmMachine {
    physical_memory_offset: usize,
}

impl HhdmMachine {
    fn user_frame_pointer(&self, phys: usize) -> NonNull<u8> {
        NonNull::new(self.frame_pointer(phys))
            .unwrap_or_else(|| panic!("AArch64 user frame {phys:#x} has a null HHDM address"))
    }

    fn physical(&self, pointer: NonNull<u8>) -> usize {
        self.physical_address(pointer).unwrap_or_else(|| {
            panic!(
                "AArch64 user frame {:#x} lies below the HHDM",
                pointer.as_ptr() as usize
            )
        })
    }
}

// SAFETY: the HHDM maps every byte of physical memory at
// `physical_memory_offset`, so `table_pointer` and `frame_pointer` reach every
// live table, kernel-heap frame, and user-pool frame; `allocate_table` returns
// a zeroed 4 KiB kernel-heap frame never reclaimed while the address space
// lives; and `physical_address` is the exact inverse of `frame_pointer`.
unsafe impl Machine for HhdmMachine {
    fn root_table(&self) -> usize {
        read_ttbr1_el1()
    }

    fn allocate_table(&self) -> Option<usize> {
        let layout = Layout::from_size_align(PAGE, PAGE).ok()?;
        // SAFETY: `layout` has non-zero 4 KiB size and alignment.
        let raw = unsafe { alloc_zeroed(layout) };
        let raw = NonNull::new(raw)?;
        self.physical_address(raw)
    }

    fn table_pointer(&self, phys: usize) -> *mut PageTable {
        self.frame_pointer(phys).cast::<PageTable>()
    }

    fn frame_pointer(&self, phys: usize) -> *mut u8 {
        phys.checked_add(self.physical_memory_offset)
            .unwrap_or_else(|| panic!("AArch64 HHDM address of {phys:#x} overflows"))
            as *mut u8
    }

    fn physical_address(&self, pointer: NonNull<u8>) -> Option<usize> {
        (pointer.as_ptr() as usize).checked_sub(self.physical_memory_offset)
    }

    fn allocate_frame(&self) -> Result<usize, AddressSpaceError> {
        let raw = allocate_user_frame_uninit_on(crate::current_processor_runtime().logical_id())
            .map_err(|_| AddressSpaceError::OutOfFrames)?;
        // SAFETY: `raw` came from the user-memory pool above as an exclusively
        // owned, `PAGE`-aligned writable frame. `dc zva` zeroes it at
        // cache-line granularity.
        unsafe {
            crate::aarch64_zero_memory(raw.as_ptr(), PAGE);
        }
        Ok(self.physical(raw))
    }

    fn allocate_frame_uninit(&self) -> Result<usize, AddressSpaceError> {
        let raw = allocate_user_frame_uninit_on(crate::current_processor_runtime().logical_id())
            .map_err(|_| AddressSpaceError::OutOfFrames)?;
        Ok(self.physical(raw))
    }

    fn allocate_frame_beside(&self, phys: usize) -> Result<usize, AddressSpaceError> {
        let old = self.user_frame_pointer(phys);
        let raw = allocate_user_frame_uninit_on_node(user_frame_node(old))
            .map_err(|_| AddressSpaceError::OutOfFrames)?;
        Ok(self.physical(raw))
    }

    fn free_frame(&self, phys: usize) {
        deallocate_user_frame_on(
            crate::current_processor_runtime().logical_id(),
            self.user_frame_pointer(phys),
        );
    }

    fn allocate_run(&self, layout: Layout) -> Result<usize, AddressSpaceError> {
        let raw =
            allocate_user_run_zeroed_on(crate::current_processor_runtime().logical_id(), layout)
                .map_err(|_| AddressSpaceError::OutOfFrames)?;
        Ok(self.physical(raw))
    }

    fn free_run(&self, phys: usize, layout: Layout) {
        deallocate_user_run_on(
            crate::current_processor_runtime().logical_id(),
            self.user_frame_pointer(phys),
            layout,
        );
    }

    fn current_owner(&self) -> MemoryOwner {
        current_user_memory_owner(crate::current_processor_runtime().logical_id())
    }

    fn bti_enabled(&self) -> bool {
        crate::cfi::branch_target_identification_enabled()
    }

    fn allocation_tags_checking(&self) -> bool {
        crate::tagging::Aarch64AllocationTags::checking()
    }

    fn make_instructions_coherent(&self, ptr: *const u8, len: usize) {
        crate::make_instructions_coherent(ptr, len);
    }

    fn barrier_before_descriptor_write(&self) {
        // SAFETY: memory barrier instruction with no memory-safety preconditions.
        unsafe {
            asm!("dmb ishst", options(nostack, preserves_flags));
        }
    }

    fn barrier_after_table_write(&self) {
        // SAFETY: orders a new table descriptor before any later translation walk.
        unsafe {
            asm!("dsb ishst", options(nostack, preserves_flags));
        }
    }

    fn barrier_after_descriptor_write(&self) {
        // SAFETY: orders newly valid descriptors before subsequent walks or
        // retried instructions.
        unsafe {
            asm!("dsb ishst", "isb", options(nostack, preserves_flags));
        }
    }

    fn flush_tlb_pages(&self, start: usize, pages: usize) {
        // SAFETY: executes at EL1; barriers and inner-shareable TLB invalidations.
        unsafe {
            flush_tlb_pages(start, pages);
        }
    }

    fn flush_tlb_sparse(&self, pages: &[usize]) {
        if pages.is_empty() {
            return;
        }
        // SAFETY: orders prior descriptor clears before TLB invalidations.
        unsafe {
            asm!("dsb ishst", options(nostack, preserves_flags));
        }
        for &page in pages {
            // SAFETY: bracketed by `dsb ishst` above and `dsb ish; isb` below.
            unsafe {
                invalidate_tlb_one(page);
            }
        }
        // SAFETY: waits for inner-shareable TLB invalidations to complete and
        // synchronizes the instruction stream.
        unsafe {
            asm!("dsb ish", "isb", options(nostack, preserves_flags));
        }
    }
}

impl InstalledMachine for HhdmMachine {
    fn installed() -> &'static Aarch64UserAddressSpace {
        user_as()
    }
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
/// any secondary processor starts.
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
        // reachable through HHDM during single-core bootstrap bring-up.
        let l0_entry = unsafe { l0_slot.read_volatile() };
        assert!(
            l0_entry & TABLE_DESCRIPTOR == TABLE_DESCRIPTOR,
            "AArch64 kernel text {va:#x} has no L0 table descriptor"
        );
        let l1 = ((l0_entry & PT_ADDR_MASK) as usize + physical_memory_offset) as *mut u64;
        // SAFETY: `l1` is a live 512-entry L1 table in HHDM and `l1_idx < 512`.
        let l1_slot = unsafe { l1.add(l1_idx) };
        // SAFETY: aligned L1 descriptor during single-core bootstrap bring-up.
        let l1_entry = unsafe { l1_slot.read_volatile() };
        assert!(
            l1_entry & TABLE_DESCRIPTOR == TABLE_DESCRIPTOR,
            "AArch64 kernel text {va:#x} is not mapped via an L1 table descriptor"
        );
        let l2 = ((l1_entry & PT_ADDR_MASK) as usize + physical_memory_offset) as *mut u64;
        // SAFETY: `l2` is a live 512-entry L2 table in HHDM and `l2_idx < 512`.
        let l2_slot = unsafe { l2.add(l2_idx) };
        // SAFETY: aligned L2 descriptor during single-core bootstrap bring-up.
        let l2_entry = unsafe { l2_slot.read_volatile() };
        assert!(
            l2_entry & VALID != 0,
            "AArch64 kernel text {va:#x} has no valid L2 descriptor"
        );
        if l2_entry & TABLE_DESCRIPTOR != TABLE_DESCRIPTOR {
            let block_span = 2 * 1024 * 1024;
            let block_start = va & !(block_span - 1);
            let block_end = block_start + block_span;
            assert!(
                block_start >= start && block_end <= end,
                "AArch64 kernel text {va:#x} shares a 2 MiB block [{block_start:#x}, \
                 {block_end:#x}) with non-text sections"
            );
            if l2_entry & PXN == 0 {
                // SAFETY: live executable 2 MiB kernel text block descriptor
                // during single-core bootstrap bring-up.
                unsafe {
                    l2_slot.write_volatile(l2_entry | GP);
                }
                guarded_entries += 1;
            }
            va = block_end;
            continue;
        }
        let l3 = ((l2_entry & PT_ADDR_MASK) as usize + physical_memory_offset) as *mut u64;
        // SAFETY: `l3` is a live 512-entry L3 table in HHDM and `l3_idx < 512`.
        let l3_slot = unsafe { l3.add(l3_idx) };
        // SAFETY: aligned L3 descriptor during single-core bootstrap bring-up.
        let l3_entry = unsafe { l3_slot.read_volatile() };
        assert!(
            l3_entry & VALID != 0,
            "AArch64 kernel text {va:#x} has no valid L3 descriptor"
        );
        if l3_entry & PXN == 0 {
            // SAFETY: live executable 4 KiB kernel text page descriptor during
            // single-core bootstrap bring-up.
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
    // SAFETY: reading `TTBR1_EL1` at EL1 has no side effects.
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
/// bracket it with `dsb ishst` and `dsb ish; isb`.
unsafe fn invalidate_tlb_one(virt: usize) {
    let va_page = virt >> 12;
    // SAFETY: `tlbi vaale1is` invalidates a translation entry by VA at EL1.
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
static USER_AS: Once<Aarch64UserAddressSpace> = Once::new();

/// Maps a physical MMIO region as Device-nGnRnE in the higher-half direct map
/// using heap-backed page tables and returns its virtual base address.
pub(crate) fn map_device_mmio(physical_base: usize, size: usize) -> usize {
    let space = user_as();
    space.map_device_mmio(physical_base, size, space.machine().physical_memory_offset)
}

/// Ensures `physical_base..physical_base + size` is accessible in the
/// higher-half direct map for an ACPI AML `SystemMemory` operation region,
/// returning its virtual base address.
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

/// Checks via the hardware stage-1 EL1 address-translation instruction whether
/// `virtual_address` currently resolves to a valid mapping.
fn is_el1_readable(virtual_address: usize) -> bool {
    let par: u64;
    // SAFETY: `at s1e1r` performs a read-only translation probe without trapping.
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

/// Initialise the boot-time user address space and register its runtime
/// custom-virtual-memory hooks.
pub fn install_user_address_space(physical_memory_offset: usize) {
    USER_AS.call_once(|| {
        Aarch64UserAddressSpace::new(HhdmMachine {
            physical_memory_offset,
        })
    });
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
    assert_eq!(
        address_space.machine().physical_memory_offset,
        physical_memory_offset
    );
    let max_end = address_space.map_tagged_memory(&handoff.memory_map);
    TaggedView::new(
        physical_memory_offset,
        TAGGED_HHDM_BASE,
        max_end,
        crate::cache_writeback_granule_bytes(),
    )
}

/// The arena's address-space surface for this backend.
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
    if let Some(address_space) = USER_AS.get() {
        address_space.invalidate_local_page(VirtAddr::new(addr));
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
