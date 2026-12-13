//! Demand-zero anonymous memory tests for [`X86UserAddressSpace`].
//!
//! Exercises lazy commit (`ensure_demand_zero_subranges`), lock-free fault-in
//! (`resolve_demand_zero_fault`), permission enforcement, copy-on-write
//! overlay, protection updates, tight shootdowns on decommit/release,
//! residency accounting, and swap aging/eviction.
//!
//! Uses `helios_kernel::UserMemoryPool` (`frame_alloc::SummaryBuddyAllocator`),
//! which relies on `with_exposed_provenance_mut` and a process-lifetime static
//! backing buffer; the same `X86UserAddressSpace` demand-zero paths are
//! verified under Miri with strict provenance in `tests/miri_vmm.rs`.

#![cfg(not(miri))]

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Once};

use helios_hal::cpu::ProcessorId;
use helios_hal::numa::{NodeId, SingleNode};
use helios_hal::vmm::{
    AddressSpace, AddressSpaceError, PageAge, PageFlags, SwapToken, Translation, VirtAddr,
    VirtRange,
};
use helios_kernel::{
    MemoryOwner, NodeRun, UserMemoryPool, allocate_user_frame_zeroed_on,
    allocate_user_run_zeroed_on, deallocate_user_frame_on, deallocate_user_run_on,
    install_user_memory_pool, user_heap_stats,
};
use helios_x86_vmm::{Machine, X86UserAddressSpace};
use x86_64::structures::paging::{Page, PageTable, PageTableFlags, PhysFrame, Size4KiB};
use x86_64::{PhysAddr, VirtAddr as X86VirtAddr};

struct TestInterruptMask;

impl helios_hal::critical_section::LocalInterruptMask for TestInterruptMask {
    fn mask() -> bool {
        false
    }

    unsafe fn restore(was_enabled: bool) {
        debug_assert!(
            !was_enabled,
            "the host test mask never reports interrupts as enabled"
        );
    }
}

helios_hal::critical_section::set_local_interrupt_mask_impl!(TestInterruptMask);

#[unsafe(no_mangle)]
extern "Rust" fn helios_current_processor() -> ProcessorId {
    ProcessorId::new(0)
}

const PAGE: usize = 4096;
const POOL_BYTES: usize = 8 * 1024 * 1024;
const ENTRY_ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;
const RO: PageFlags = PageFlags::READ;
const RW: PageFlags = PageFlags::READ.union(PageFlags::WRITE);

fn serialise() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    static POOL: Once = Once::new();
    let guard = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    POOL.call_once(|| {
        let layout = Layout::from_size_align(POOL_BYTES, PAGE).expect("pool layout");
        // SAFETY: `layout` has non-zero size and page alignment; leaked once
        // for the lifetime of the test process.
        let base = unsafe { alloc_zeroed(layout) } as usize;
        assert!(base != 0, "user pool allocation failed");
        install_user_memory_pool(UserMemoryPool::new(
            &SingleNode::new(1),
            ProcessorId::new(0),
            &[NodeRun {
                start: base,
                end: base + POOL_BYTES,
                node: NodeId::FIRST,
            }],
        ));
    });
    guard
}

fn pool_allocated_bytes() -> usize {
    user_heap_stats().allocated_bytes
}

struct HostMemory {
    root: PhysFrame,
    tables: Mutex<Vec<usize>>,
    owner: AtomicU64,
    shootdowns: Mutex<Vec<(usize, usize)>>,
}

impl HostMemory {
    fn new(owner: u64) -> Self {
        let tables = Mutex::new(Vec::new());
        let root = alloc_table_frame(&tables);
        Self {
            root,
            tables,
            owner: AtomicU64::new(owner),
            shootdowns: Mutex::new(Vec::new()),
        }
    }

    fn take_shootdowns(&self) -> Vec<(usize, usize)> {
        core::mem::take(&mut *self.shootdowns.lock().expect("shootdowns lock"))
    }

    fn raw_leaf(&self, virt: usize) -> Option<u64> {
        let page = Page::<Size4KiB>::containing_address(X86VirtAddr::new(virt as u64));
        let mut table = self.root.start_address().as_u64() as *const PageTable;
        for index in [page.p4_index(), page.p3_index(), page.p2_index()] {
            let slot = usize::from(index);
            // SAFETY: `table` is a live 512-entry page table owned by `self`.
            let entry_ptr = unsafe { table.cast::<AtomicU64>().add(slot) };
            // SAFETY: `entry_ptr` points to an aligned live entry.
            let raw = unsafe { &*entry_ptr }.load(Ordering::Acquire);
            if raw == 0 {
                return None;
            }
            table = (raw & ENTRY_ADDR_MASK) as *const PageTable;
        }
        let leaf_slot = usize::from(page.p1_index());
        // SAFETY: `table` is a live 512-entry L1 table and `leaf_slot < 512`.
        let leaf_ptr = unsafe { table.cast::<AtomicU64>().add(leaf_slot) };
        // SAFETY: `leaf_ptr` points to an aligned live entry.
        Some(unsafe { &*leaf_ptr }.load(Ordering::Acquire))
    }
}

impl Drop for HostMemory {
    fn drop(&mut self) {
        let layout = Layout::from_size_align(PAGE, PAGE).expect("table layout");
        for start in self.tables.get_mut().expect("tables lock").drain(..) {
            // SAFETY: every table address came from `alloc_zeroed(layout)`.
            unsafe { dealloc(start as *mut u8, layout) };
        }
    }
}

fn alloc_table_frame(tables: &Mutex<Vec<usize>>) -> PhysFrame {
    let layout = Layout::from_size_align(PAGE, PAGE).expect("table layout");
    // SAFETY: `layout` has non-zero size and page alignment.
    let ptr = unsafe { alloc_zeroed(layout) } as usize;
    assert!(ptr != 0, "table frame allocation failed");
    tables.lock().expect("tables lock").push(ptr);
    PhysFrame::from_start_address(PhysAddr::new(ptr as u64)).expect("4 KiB aligned table")
}

struct TestHost(Arc<HostMemory>);

// SAFETY: table frames live until `HostMemory` drops; user frames come from
// `UserMemoryPool` and their physical address equals their host pointer.
unsafe impl Machine for TestHost {
    fn root_table(&self) -> PhysFrame {
        self.0.root
    }

    fn allocate_table(&self) -> Option<PhysFrame> {
        Some(alloc_table_frame(&self.0.tables))
    }

    fn frame_pointer(&self, phys: usize) -> *mut u8 {
        phys as *mut u8
    }

    fn physical_address(&self, pointer: NonNull<u8>) -> Option<usize> {
        Some(pointer.as_ptr() as usize)
    }

    fn allocate_frame(&self) -> Result<usize, AddressSpaceError> {
        let frame = allocate_user_frame_zeroed_on(ProcessorId::new(0))
            .map_err(|_| AddressSpaceError::OutOfFrames)?;
        Ok(frame.as_ptr() as usize)
    }

    fn allocate_frame_beside(&self, _phys: usize) -> Result<usize, AddressSpaceError> {
        self.allocate_frame()
    }

    fn free_frame(&self, phys: usize) {
        let ptr = NonNull::new(phys as *mut u8).expect("non-null user frame");
        deallocate_user_frame_on(ProcessorId::new(0), ptr);
    }

    fn allocate_run(&self, layout: Layout) -> Result<usize, AddressSpaceError> {
        let run = allocate_user_run_zeroed_on(ProcessorId::new(0), layout)
            .map_err(|_| AddressSpaceError::OutOfFrames)?;
        Ok(run.as_ptr() as usize)
    }

    fn free_run(&self, phys: usize, layout: Layout) {
        let ptr = NonNull::new(phys as *mut u8).expect("non-null user run");
        deallocate_user_run_on(ProcessorId::new(0), ptr, layout);
    }

    fn current_owner(&self) -> MemoryOwner {
        MemoryOwner::new(self.0.owner.load(Ordering::Acquire))
    }

    fn invalidate_local(&self, _range: VirtRange) {}

    fn shootdown(&self, range: VirtRange) {
        self.0
            .shootdowns
            .lock()
            .expect("shootdowns lock")
            .push((range.start.raw(), range.byte_len));
    }
}

fn fresh(owner: u64) -> (Arc<HostMemory>, X86UserAddressSpace<TestHost>) {
    let memory = Arc::new(HostMemory::new(owner));
    let space = X86UserAddressSpace::new(TestHost(Arc::clone(&memory)), 4);
    (memory, space)
}

#[test]
fn demand_zero_allocates_on_first_fault_and_enforces_permissions() {
    let _guard = serialise();
    let before_pool = pool_allocated_bytes();
    let (memory, space) = fresh(11);

    let reservation = space.reserve(16 * PAGE).unwrap();
    let range = VirtRange::new(reservation.start, 16 * PAGE);
    space.ensure_demand_zero_subranges(range, RW).unwrap();

    // Zero frames allocated, zero resident bytes, zero shootdowns.
    assert_eq!(pool_allocated_bytes(), before_pool);
    assert_eq!(space.owned_resident_bytes(11), 0);
    assert!(memory.take_shootdowns().is_empty());
    assert_eq!(space.translate(reservation.start), Translation::Reserved);

    // Execute fault on non-executable demand-zero page is rejected without allocating.
    let p0 = reservation.start;
    assert_eq!(space.resolve_demand_zero_fault(p0, false, true), Ok(false));
    assert_eq!(pool_allocated_bytes(), before_pool);

    // Read fault materializes a single zeroed frame without shootdown.
    assert_eq!(space.resolve_demand_zero_fault(p0, false, false), Ok(true));
    assert_eq!(pool_allocated_bytes(), before_pool + PAGE);
    assert_eq!(space.owned_resident_bytes(11), PAGE as u64);
    assert!(memory.take_shootdowns().is_empty());

    let frame = match space.translate(p0) {
        Translation::Committed { frame, flags } => {
            assert_eq!(flags, RW);
            frame
        }
        other => panic!("expected committed translation, got {other:?}"),
    };
    // SAFETY: `frame` is a live zeroed user-pool frame.
    let bytes = unsafe { core::slice::from_raw_parts(frame.phys_addr() as *const u8, PAGE) };
    assert!(bytes.iter().all(|&b| b == 0));

    // A second fault call on the already-present page does not allocate or leak.
    assert_eq!(space.resolve_demand_zero_fault(p0, true, false), Ok(false));
    assert_eq!(pool_allocated_bytes(), before_pool + PAGE);

    // Protect a subrange to RO: untouched demand-zero pages update without shootdown,
    // and writes to them are rejected without allocating.
    let ro_sub = VirtRange::new(VirtAddr::new(reservation.start.raw() + 4 * PAGE), 4 * PAGE);
    space.protect(ro_sub, RO).unwrap();
    assert!(memory.take_shootdowns().is_empty());
    assert_eq!(
        space.resolve_demand_zero_fault(ro_sub.start, true, false),
        Ok(false)
    );
    assert_eq!(pool_allocated_bytes(), before_pool + PAGE);
    // Read on RO demand-zero succeeds and maps without WRITABLE bit.
    assert_eq!(
        space.resolve_demand_zero_fault(ro_sub.start, false, false),
        Ok(true)
    );
    let ro_raw = memory.raw_leaf(ro_sub.start.raw()).unwrap();
    assert_eq!(ro_raw & PageTableFlags::WRITABLE.bits(), 0);
    assert_eq!(space.owned_resident_bytes(11), 2 * PAGE as u64);

    // Decommit shoots down ONLY the two materialized pages (p0 in the RW
    // region and p4 in the RO region) and nothing for the untouched [p8..p16).
    space.decommit_committed_subranges(range).unwrap();
    assert_eq!(
        memory.take_shootdowns(),
        [(reservation.start.raw(), PAGE), (ro_sub.start.raw(), PAGE),]
    );
    assert_eq!(space.owned_resident_bytes(11), 0);
    assert_eq!(pool_allocated_bytes(), before_pool);
    space.release(reservation).unwrap();
}

#[test]
fn cow_overlay_over_demand_zero_avoids_shootdown_and_frame_churn() {
    let _guard = serialise();
    let before_pool = pool_allocated_bytes();
    let (memory, space) = fresh(12);

    let image_bytes = vec![0xA5u8; 4 * PAGE];
    let image = space.create_cow_image(&image_bytes).unwrap();
    let after_image_pool = pool_allocated_bytes();
    assert_eq!(after_image_pool, before_pool + 4 * PAGE);

    let reservation = space.reserve(16 * PAGE).unwrap();
    // Emulates Wasmtime MemoryImageSlot::instantiate(): mprotect(RW) over 16
    // pages, then map_cow_image over the first 4 pages.
    space.ensure_demand_zero_subranges(reservation, RW).unwrap();
    let cow_range = VirtRange::new(reservation.start, 4 * PAGE);
    space.map_cow_image(cow_range, image, RW).unwrap();

    // Overlaying CoW onto untouched demand-zero pages requires zero shootdowns
    // and allocates zero private frames.
    assert!(memory.take_shootdowns().is_empty());
    assert_eq!(pool_allocated_bytes(), after_image_pool);
    assert_eq!(space.owned_resident_bytes(12), 0);

    // Fault one page in the zero tail and break one CoW page.
    let tail_page = VirtAddr::new(reservation.start.raw() + 10 * PAGE);
    assert_eq!(
        space.resolve_demand_zero_fault(tail_page, true, false),
        Ok(true)
    );
    assert_eq!(space.resolve_cow_fault(reservation.start), Ok(true));
    assert_eq!(space.owned_resident_bytes(12), 2 * PAGE as u64);
    assert_eq!(pool_allocated_bytes(), after_image_pool + 2 * PAGE);

    // Decommit clears CoW + tail cleanly and returns all private frames.
    space.decommit_committed_subranges(reservation).unwrap();
    assert_eq!(space.owned_resident_bytes(12), 0);
    assert_eq!(pool_allocated_bytes(), after_image_pool);

    space.release(reservation).unwrap();
    space.release_cow_image(image).unwrap();
    assert_eq!(pool_allocated_bytes(), before_pool);
}

#[test]
fn swap_aging_and_eviction_skip_untouched_demand_zero_pages() {
    let _guard = serialise();
    let before_pool = pool_allocated_bytes();
    let (_memory, space) = fresh(13);

    let reservation = space.reserve(8 * PAGE).unwrap();
    space.ensure_demand_zero_subranges(reservation, RW).unwrap();

    // Touch only page 2 and page 5.
    let p2 = VirtAddr::new(reservation.start.raw() + 2 * PAGE);
    let p5 = VirtAddr::new(reservation.start.raw() + 5 * PAGE);
    assert_eq!(space.resolve_demand_zero_fault(p2, true, false), Ok(true));
    assert_eq!(space.resolve_demand_zero_fault(p5, true, false), Ok(true));

    // Aging visits ONLY the two materialized pages.
    let mut visited = Vec::new();
    space.scan_committed_pages(13, |addr, _flags, age| {
        visited.push((addr, age));
        true
    });
    assert_eq!(visited, [(p2, PageAge::Hot), (p5, PageAge::Hot)]);

    // Detaching an untouched demand-zero page fails with NotCommitted while
    // detaching a materialized page succeeds.
    let p1 = VirtAddr::new(reservation.start.raw() + PAGE);
    let t1 = SwapToken::new(1).unwrap();
    let t2 = SwapToken::new(2).unwrap();
    let mut results = Vec::new();
    space.detach_pages(&[(p1, t1), (p2, t2)], &mut results);
    assert!(matches!(results[0], Err(AddressSpaceError::NotCommitted)));
    let detached = results.pop().unwrap().unwrap();
    space.free_detached_page(detached);

    assert_eq!(space.owned_resident_bytes(13), PAGE as u64);
    assert_eq!(pool_allocated_bytes(), before_pool + PAGE);

    space.release(reservation).unwrap();
    assert_eq!(pool_allocated_bytes(), before_pool);
}
