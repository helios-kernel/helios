//! The x86_64 user virtual address space of the running kernel.
//!
//! The address space itself — reservations, the reservation lock and
//! every page-table walk — is [`helios_x86_vmm::X86UserAddressSpace`].
//! This module is the machine it runs on: [`HhdmMachine`] reads `CR3`,
//! reaches physical memory through Limine's higher-half direct map
//! (HHDM), takes table frames from the kernel heap and user frames from
//! the user-memory pool, and invalidates translations with `INVLPG` and
//! the dedicated local-APIC shootdown IPI, which waits for every active
//! online processor to acknowledge (while parked idle processors flush
//! lazily on wake) before old frames return to the pool. It also
//! installs the one address space the image has and the runtime hooks
//! that reach it.

use core::alloc::Layout;
use core::ptr::NonNull;

use helios_hal::vmm::{AddressSpace, AddressSpaceError, PageFlags, VirtAddr, VirtRange};
use helios_kernel::runtime_memory::{self, RuntimeMemoryHooks};
use helios_kernel::{
    AllocationTagHooks, FiberStackVmHooks, MemoryOwner, ResidencyVmHooks, SwapVmHooks,
    WriteFaultAction, allocate_user_frame_uninit_on_node, allocate_user_frame_zeroed_on,
    allocate_user_run_zeroed_on, current_user_memory_owner, deallocate_user_frame_on,
    deallocate_user_run_on, install_fiber_stack_hooks, install_residency_hooks, install_swap_hooks,
    residency_vm_hooks, swap_vm_hooks, user_frame_node,
};
use helios_x86_vmm::{InstalledMachine, Machine};
use spin::Once;
use x86_64::registers::control::Cr3;
use x86_64::structures::paging::{FrameAllocator, PhysFrame};

use crate::smp::{self, DirectMappedFrameAllocator};

/// The image's user address space: the shared x86 page-table logic over
/// this machine's direct map.
pub type X86UserAddressSpace = helios_x86_vmm::X86UserAddressSpace<HhdmMachine>;

const PAGE: usize = helios_hal::pmm::PhysFrame::SIZE;

/// The running kernel's machine: the tables `CR3` names, physical memory
/// at a fixed offset in the HHDM, and the kernel heap and user pool as
/// frame sources.
pub struct HhdmMachine {
    physical_memory_offset: usize,
}

impl HhdmMachine {
    fn user_frame_pointer(&self, phys: usize) -> NonNull<u8> {
        NonNull::new(self.frame_pointer(phys))
            .unwrap_or_else(|| panic!("x86 user frame {phys:#x} has a null HHDM address"))
    }

    fn physical(&self, pointer: NonNull<u8>) -> usize {
        self.physical_address(pointer).unwrap_or_else(|| {
            panic!(
                "x86 user frame {:#x} lies below the HHDM",
                pointer.as_ptr() as usize
            )
        })
    }
}

// SAFETY: the HHDM maps every byte of physical memory at
// `physical_memory_offset`, so `frame_pointer` reaches every frame the
// tables, the kernel heap and the user pool hold; `allocate_table` takes
// a zeroed frame of the kernel heap, which lives in the HHDM and is never
// given back; and `physical_address` subtracts the offset `frame_pointer`
// adds.
unsafe impl Machine for HhdmMachine {
    fn root_table(&self) -> PhysFrame {
        Cr3::read().0
    }

    fn allocate_table(&self) -> Option<PhysFrame> {
        DirectMappedFrameAllocator {
            physical_memory_offset: self.physical_memory_offset,
        }
        .allocate_frame()
    }

    fn frame_pointer(&self, phys: usize) -> *mut u8 {
        phys.checked_add(self.physical_memory_offset)
            .unwrap_or_else(|| panic!("x86 HHDM address of {phys:#x} overflows")) as *mut u8
    }

    fn physical_address(&self, pointer: NonNull<u8>) -> Option<usize> {
        (pointer.as_ptr() as usize).checked_sub(self.physical_memory_offset)
    }

    fn allocate_frame(&self) -> Result<usize, AddressSpaceError> {
        let raw = allocate_user_frame_zeroed_on(smp::current_processor())
            .map_err(|_| AddressSpaceError::OutOfFrames)?;
        Ok(self.physical(raw))
    }

    fn allocate_frame_beside(&self, phys: usize) -> Result<usize, AddressSpaceError> {
        let node = user_frame_node(self.user_frame_pointer(phys));
        let raw =
            allocate_user_frame_uninit_on_node(node).map_err(|_| AddressSpaceError::OutOfFrames)?;
        Ok(self.physical(raw))
    }

    fn free_frame(&self, phys: usize) {
        deallocate_user_frame_on(smp::current_processor(), self.user_frame_pointer(phys));
    }

    fn allocate_run(&self, layout: Layout) -> Result<usize, AddressSpaceError> {
        let raw = allocate_user_run_zeroed_on(smp::current_processor(), layout)
            .map_err(|_| AddressSpaceError::OutOfFrames)?;
        Ok(self.physical(raw))
    }

    fn free_run(&self, phys: usize, layout: Layout) {
        deallocate_user_run_on(
            smp::current_processor(),
            self.user_frame_pointer(phys),
            layout,
        );
    }

    fn current_owner(&self) -> MemoryOwner {
        current_user_memory_owner(smp::current_processor())
    }

    fn invalidate_local(&self, range: VirtRange) {
        smp::flush_tlb_range_local(range.start.raw(), range.byte_len);
    }

    fn shootdown(&self, range: VirtRange) {
        smp::shootdown_tlb_range(range.start.raw(), range.byte_len);
    }
}

impl InstalledMachine for HhdmMachine {
    fn installed() -> &'static X86UserAddressSpace {
        user_as()
    }
}

/// The kernel's view of this backend's swap surface.
static X86_SWAP_HOOKS: SwapVmHooks = swap_vm_hooks::<X86UserAddressSpace>(crate::read_tsc);

/// The kernel's view of how much of the user pool each instance holds.
static X86_RESIDENCY_HOOKS: ResidencyVmHooks = residency_vm_hooks::<X86UserAddressSpace>();

static USER_AS: Once<X86UserAddressSpace> = Once::new();

/// Initialise the boot-time user address space and install the
/// runtime custom-virtual-memory hooks. Must be called once on the
/// bootstrap CPU after Limine handoff is processed and before any
/// runtime engine is constructed.
pub fn install_user_address_space(physical_memory_offset: usize, processor_count: usize) {
    USER_AS.call_once(|| {
        X86UserAddressSpace::new(
            HhdmMachine {
                physical_memory_offset,
            },
            processor_count,
        )
    });
    runtime_memory::install_hooks(&X86_VMM_HOOKS);
    install_swap_hooks(&X86_SWAP_HOOKS);
    install_residency_hooks(&X86_RESIDENCY_HOOKS);
    install_fiber_stack_hooks(&X86_FIBER_STACK_HOOKS);
}

/// The installed user address space, for the backend's device hooks.
pub(crate) fn user_address_space() -> &'static X86UserAddressSpace {
    user_as()
}

fn user_as() -> &'static X86UserAddressSpace {
    USER_AS
        .get()
        .expect("X86UserAddressSpace accessed before install_user_address_space")
}

/// One reserved user page for `exceptions::verify_page_fault_returns` to
/// fault on, with its leaf page table already in place.
///
/// The probe's fault is resolved from the page-fault dispatcher, and the
/// only address-space operation allowed there is the one a fiber stack's
/// fault takes: `commit_demand_page`, which writes one leaf entry under
/// no lock and broadcasts nothing, because an unmapped-to-mapped
/// transition invalidates no translation anywhere. The dispatcher may
/// have interrupted a holder of the address-space lock, and a TLB
/// shootdown from a context that cannot take the shootdown IPI is what
/// `smp::shootdown_tlb_range` refuses. The locked `commit` the probe used
/// to resolve its fault with did both; bench run 34443906698 stalled its
/// candidate kernel with its fourth processor inside that broadcast.
pub(crate) fn reserve_probe_page() -> VirtRange {
    let range = user_as()
        .reserve(PAGE)
        .unwrap_or_else(|error| panic!("x86 page-fault probe could not reserve a page: {error}"));
    user_as()
        .prepare_demand_commit(range, PageFlags::READ | PageFlags::WRITE)
        .unwrap_or_else(|error| {
            panic!(
                "x86 page-fault probe could not prepare {:#x} for a demand commit: {error}",
                range.start.raw()
            )
        });
    range
}

/// Maps `frame` at the probe's page from the page-fault dispatcher:
/// lock-free and shootdown-free, see `reserve_probe_page`.
pub(crate) fn commit_probe_page(start: usize, frame: NonNull<u8>) {
    user_as()
        .commit_demand_page(
            VirtAddr::new(start),
            frame,
            PageFlags::READ | PageFlags::WRITE,
        )
        .unwrap_or_else(|error| {
            panic!("x86 page-fault probe could not commit {start:#x}: {error}")
        });
}

/// Gives the probe's page and the frame mapped at it back once the probe
/// has read it. Runs with interrupts enabled, where the shootdown the
/// unmap broadcasts can be acknowledged by everyone it reaches.
pub(crate) fn release_probe_page(range: VirtRange) {
    user_as()
        .end_demand_commit(range, range)
        .unwrap_or_else(|error| {
            panic!(
                "x86 page-fault probe could not end the demand commit of {:#x}: {error}",
                range.start.raw()
            )
        });
    user_as().release(range).unwrap_or_else(|error| {
        panic!(
            "x86 page-fault probe could not release {:#x}: {error}",
            range.start.raw()
        )
    });
}

/// Runtime custom-virtual-memory hook table for the x86 backend.
/// Address-space mutations and copy-on-write memory images route through the
/// singleton `X86UserAddressSpace`.
pub static X86_VMM_HOOKS: RuntimeMemoryHooks =
    runtime_memory::runtime_memory_hooks::<X86UserAddressSpace>();

/// Lock-free classification of a present write fault in the user address space.
pub(crate) fn classify_write_fault(addr: usize) -> WriteFaultAction {
    let Some(space) = USER_AS.get() else {
        return WriteFaultAction::Unhandled;
    };
    space.classify_write_fault(VirtAddr::new(addr))
}

/// Lock-free check of whether `addr`'s user leaf entry is currently `PRESENT`.
pub(crate) fn is_page_present(addr: usize) -> bool {
    let Some(space) = USER_AS.get() else {
        return false;
    };
    space.is_page_present(VirtAddr::new(addr))
}

/// Flushes this processor's local TLB entry for the page containing `addr`.
pub(crate) fn invalidate_local_page(addr: usize) {
    if let Some(space) = USER_AS.get() {
        space.invalidate_local_page(VirtAddr::new(addr));
    }
}

/// Resolves a copy-on-write write fault on the faulting fiber's stack.
pub(crate) fn resolve_cow_fault(addr: usize) -> Result<bool, AddressSpaceError> {
    let Some(space) = USER_AS.get() else {
        return Ok(false);
    };
    space.resolve_cow_fault(VirtAddr::new(addr))
}

/// Lock-free resolution of a not-present fault on a demand-zero user page.
pub(crate) fn resolve_demand_zero_fault(
    addr: usize,
    is_write: bool,
    is_exec: bool,
) -> Result<bool, AddressSpaceError> {
    let Some(space) = USER_AS.get() else {
        return Ok(false);
    };
    space.resolve_demand_zero_fault(VirtAddr::new(addr), is_write, is_exec)
}

/// The arena's address-space surface for this backend.
///
/// Separate from [`X86_VMM_HOOKS`] because it is a different contract:
/// that one answers the runtime's C mmap ABI, this one is the typed
/// route the kernel's fiber-stack arena takes to the same address
/// space, and one of its entries runs in page-fault context where the
/// other's may not.
static X86_FIBER_STACK_HOOKS: FiberStackVmHooks =
    FiberStackVmHooks::for_address_space::<X86UserAddressSpace>(AllocationTagHooks::NONE);
