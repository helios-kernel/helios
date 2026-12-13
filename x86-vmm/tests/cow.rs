//! Copy-on-write memory image lifecycle, page-table encoding, fault resolution,
//! shootdown ordering, and byte-exact reclamation tests for
//! [`X86UserAddressSpace`].
//!
//! Uses `helios_kernel::UserMemoryPool` (`frame_alloc::SummaryBuddyAllocator`),
//! which relies on `with_exposed_provenance_mut` and a process-lifetime static
//! backing buffer; the same `X86UserAddressSpace` CoW paths are verified under
//! Miri with strict provenance in `tests/miri_vmm.rs`.

#![cfg(not(miri))]

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Once};

use helios_hal::cpu::ProcessorId;
use helios_hal::device::DmaPlacement;
use helios_hal::numa::{NodeId, SingleNode};
use helios_hal::vmm::{
    AddressSpace, AddressSpaceError, PageFlags, SwapToken, Translation, VirtAddr, VirtRange,
};
use helios_kernel::{
    MemoryOwner, NodeRun, UserMemoryPool, WriteFaultAction, allocate_user_frame_zeroed_on,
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
const COW_BIT: u64 = PageTableFlags::BIT_11.bits();
const RW: PageFlags = PageFlags::READ.union(PageFlags::WRITE);

fn serialise() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    static POOL: Once = Once::new();
    let guard = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    POOL.call_once(|| {
        let layout = Layout::from_size_align(POOL_BYTES, PAGE).expect("pool layout");
        // SAFETY: `layout` has non-zero size and page alignment.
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

struct CowHostMemory {
    root: PhysFrame,
    tables: Mutex<Vec<usize>>,
    owner: AtomicU64,
    shootdowns: Mutex<Vec<(usize, usize)>>,
    fail_frame_alloc: AtomicBool,
}

impl CowHostMemory {
    fn new(owner: u64) -> Self {
        let tables = Mutex::new(Vec::new());
        let root = alloc_table_frame(&tables);
        Self {
            root,
            tables,
            owner: AtomicU64::new(owner),
            shootdowns: Mutex::new(Vec::new()),
            fail_frame_alloc: AtomicBool::new(false),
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
            // SAFETY: `table` is a live 512-entry page table owned by this
            // fixture and `slot < 512`.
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

    fn frame_slice(&self, phys: usize) -> &[u8] {
        // SAFETY: `phys` is a live `UserMemoryPool` frame whose physical
        // address equals its host pointer.
        unsafe { core::slice::from_raw_parts(phys as *const u8, PAGE) }
    }

    fn write_frame_byte(&self, phys: usize, offset: usize, value: u8) {
        assert!(offset < PAGE);
        let target = (phys + offset) as *mut u8;
        // SAFETY: `phys` is a live private `UserMemoryPool` frame whose
        // physical address equals its host pointer and `offset < PAGE`.
        unsafe { target.write(value) };
    }
}

impl Drop for CowHostMemory {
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

struct CowHost(Arc<CowHostMemory>);

// SAFETY: table frames are live host allocations kept until `CowHostMemory`
// drops; user frames and runs come from `UserMemoryPool` and their physical
// address equals their host pointer.
unsafe impl Machine for CowHost {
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
        if self.0.fail_frame_alloc.load(Ordering::Acquire) {
            return Err(AddressSpaceError::OutOfFrames);
        }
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

fn fixture(owner: u64) -> (X86UserAddressSpace<CowHost>, Arc<CowHostMemory>) {
    let mem = Arc::new(CowHostMemory::new(owner));
    let space = X86UserAddressSpace::new(CowHost(mem.clone()), 2);
    (space, mem)
}

fn translated_frame(space: &X86UserAddressSpace<CowHost>, addr: VirtAddr) -> usize {
    match space.translate(addr) {
        Translation::Committed { frame, .. } => frame.phys_addr(),
        other => panic!("expected committed translation at {addr:?}, got {other:?}"),
    }
}

#[test]
fn cow_image_shares_frames_across_slots_and_breaks_privately_on_write_fault() {
    let _guard = serialise();
    let baseline = pool_allocated_bytes();
    let (space, mem) = fixture(7);

    let mut data = vec![0u8; 2 * PAGE];
    data[0] = 0x11;
    data[PAGE - 1] = 0x22;
    data[PAGE] = 0x33;
    data[2 * PAGE - 1] = 0x44;

    let image = space.create_cow_image(&data).expect("create_cow_image");
    assert_eq!(pool_allocated_bytes(), baseline + 2 * PAGE);

    let slot_a = space.reserve(4 * PAGE).expect("reserve slot A");
    let slot_b = space.reserve(4 * PAGE).expect("reserve slot B");
    // Simulate Wasmtime's `MemoryImageSlot::instantiate`: first expose RW,
    // then map the CoW image over a sub-range. The temporary anonymous frames
    // behind the sub-range must be freed back to the pool.
    let map_a = VirtRange::new(slot_a.start, 2 * PAGE);
    let map_b = VirtRange::new(slot_b.start, 2 * PAGE);
    space.commit(map_a, RW).expect("pre-commit slot A");
    assert_eq!(pool_allocated_bytes(), baseline + 4 * PAGE);

    space
        .map_cow_image(map_a, image, RW)
        .expect("map_cow_image onto committed slot A");
    space
        .map_cow_image(map_b, image, RW)
        .expect("map_cow_image onto uncommitted slot B");
    // Only the 2 image frames remain allocated; slot A's 2 old anonymous frames
    // were reclaimed.
    assert_eq!(pool_allocated_bytes(), baseline + 2 * PAGE);
    // Unbroken CoW mappings are not private resident bytes of owner 7.
    assert_eq!(space.owned_resident_bytes(7), 0);

    // Both slots share the exact same physical frames read-only with COW_BIT.
    let p0_a = translated_frame(&space, slot_a.start);
    let p0_b = translated_frame(&space, slot_b.start);
    let p1_a = translated_frame(&space, VirtAddr::new(slot_a.start.raw() + PAGE));
    let p1_b = translated_frame(&space, VirtAddr::new(slot_b.start.raw() + PAGE));
    assert_eq!(p0_a, p0_b);
    assert_eq!(p1_a, p1_b);
    assert_eq!(mem.frame_slice(p0_a)[0], 0x11);
    assert_eq!(mem.frame_slice(p1_a)[0], 0x33);

    let raw_a0 = mem.raw_leaf(slot_a.start.raw()).expect("leaf A0");
    assert_ne!(raw_a0 & COW_BIT, 0);
    assert_eq!(raw_a0 & PageTableFlags::WRITABLE.bits(), 0);
    assert_eq!(
        space.classify_write_fault(slot_a.start),
        WriteFaultAction::CopyOnWrite
    );

    // Break CoW on page 0 of slot A.
    mem.take_shootdowns();
    assert_eq!(space.resolve_cow_fault(slot_a.start), Ok(true));
    assert!(
        !mem.take_shootdowns().is_empty(),
        "breaking CoW must shoot down stale RO TLB entries on other CPUs"
    );
    assert_eq!(pool_allocated_bytes(), baseline + 3 * PAGE);
    assert_eq!(space.owned_resident_bytes(7), PAGE as u64);

    let broken_a0 = translated_frame(&space, slot_a.start);
    assert_ne!(broken_a0, p0_b, "slot A page 0 now owns a private frame");
    assert_eq!(mem.frame_slice(broken_a0), &data[..PAGE]);
    let raw_broken = mem.raw_leaf(slot_a.start.raw()).expect("broken leaf");
    assert_eq!(raw_broken & COW_BIT, 0);
    assert_ne!(raw_broken & PageTableFlags::WRITABLE.bits(), 0);
    assert_eq!(
        space.classify_write_fault(slot_a.start),
        WriteFaultAction::StaleTlb
    );

    // Mutate slot A's private copy and verify slot B's shared frame is untouched.
    mem.write_frame_byte(broken_a0, 0, 0xff);
    assert_eq!(mem.frame_slice(p0_b)[0], 0x11);

    // Release the image handle BEFORE unmapping slots (Wasmtime C ABI contract):
    // frames must stay alive until both slots release their mappings.
    space
        .release_cow_image(image)
        .expect("release image handle");
    assert_eq!(pool_allocated_bytes(), baseline + 3 * PAGE);
    assert_eq!(
        space.map_cow_image(map_a, image, RW),
        Err(AddressSpaceError::InvalidCowImage)
    );

    // Decommit slot A: frees slot A's private frame, keeps shared image alive for slot B.
    space
        .decommit_committed_subranges(slot_a)
        .expect("decommit slot A");
    assert_eq!(pool_allocated_bytes(), baseline + 2 * PAGE);
    assert_eq!(space.owned_resident_bytes(7), 0);
    assert_eq!(mem.frame_slice(p0_b)[0], 0x11);

    // Release slot B: drops final CoW references and reclaims the 2 image frames.
    space.release(slot_b).expect("release slot B");
    space.release(slot_a).expect("release slot A");
    assert_eq!(pool_allocated_bytes(), baseline);
}

#[test]
fn cow_respects_protect_swap_substitute_and_oom() {
    let _guard = serialise();
    let baseline = pool_allocated_bytes();
    let (space, mem) = fixture(9);

    let data = vec![0x5au8; 2 * PAGE];
    let image = space.create_cow_image(&data).expect("create_cow_image");
    let slot = space.reserve(2 * PAGE).expect("reserve slot");
    space.map_cow_image(slot, image, RW).expect("map_cow_image");

    // Protecting a CoW region to READ-only prevents CoW resolution on writes.
    space.protect(slot, PageFlags::READ).expect("protect RO");
    assert_eq!(space.resolve_cow_fault(slot.start), Ok(false));
    let raw_ro = mem.raw_leaf(slot.start.raw()).expect("leaf");
    assert_ne!(raw_ro & COW_BIT, 0);
    assert_eq!(raw_ro & PageTableFlags::WRITABLE.bits(), 0);

    // Restoring READ|WRITE keeps the hardware leaf read-only + COW_BIT so the
    // shared image frame is never exposed writable.
    space.protect(slot, RW).expect("protect RW");
    let raw_rw = mem.raw_leaf(slot.start.raw()).expect("leaf");
    assert_ne!(raw_rw & COW_BIT, 0);
    assert_eq!(raw_rw & PageTableFlags::WRITABLE.bits(), 0);

    // OOM during CoW break leaves the CoW PTE intact.
    mem.fail_frame_alloc.store(true, Ordering::Release);
    assert_eq!(
        space.resolve_cow_fault(slot.start),
        Err(AddressSpaceError::OutOfFrames)
    );
    assert_ne!(mem.raw_leaf(slot.start.raw()).expect("leaf") & COW_BIT, 0);
    mem.fail_frame_alloc.store(false, Ordering::Release);

    // Unbroken CoW page refuses swap-out; broken CoW page swaps out cleanly.
    let tok = SwapToken::new(1).unwrap();
    let mut detached = Vec::new();
    space.detach_pages(&[(slot.start, tok)], &mut detached);
    assert_eq!(
        detached.pop().unwrap().unwrap_err(),
        AddressSpaceError::Substituted
    );
    assert_eq!(space.resolve_cow_fault(slot.start), Ok(true));
    space.detach_pages(&[(slot.start, tok)], &mut detached);
    let page = detached.pop().unwrap().expect("detach broken CoW page");
    assert_eq!(page.flags(), RW);
    assert_eq!(page.bytes(), &[0x5au8; PAGE]);
    space.free_detached_page(page);

    // Substitute over page 1 (still unbroken CoW): does not double-free shared
    // image frame and decrements CoW mapped count cleanly.
    let page1 = VirtRange::new(VirtAddr::new(slot.start.raw() + PAGE), PAGE);
    let run = space
        .allocate_run(
            PAGE,
            DmaPlacement {
                align: PAGE as u64,
                limit: u64::MAX,
            },
        )
        .expect("allocate run");
    space
        .substitute_memory(page1, run, RW)
        .expect("substitute over unbroken CoW page");
    space.withdraw(page1).expect("withdraw substitution");
    space.free_run(run, PAGE as u64).expect("free run");

    space.release(slot).expect("release slot");
    space.release_cow_image(image).expect("release image");
    assert_eq!(pool_allocated_bytes(), baseline);
}
