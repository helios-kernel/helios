//! Verifies that `X86UserAddressSpace::unmap_range` walks to each level-1 page
//! table once per 2 MiB block in both passes, shoots down only the tight span
//! of retired leaves, and frees frames only after the shootdown completes.

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::collections::BTreeMap;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use helios_hal::vmm::{
    AddressSpace, AddressSpaceError, PageFlags, Translation, VirtAddr, VirtRange,
};
use helios_kernel::MemoryOwner;
use helios_x86_vmm::{Machine, X86UserAddressSpace};
use x86_64::PhysAddr;
use x86_64::structures::paging::PhysFrame;

const PAGE: usize = 4096;
const RW: PageFlags = PageFlags::READ.union(PageFlags::WRITE);

struct Allocation {
    ptr: NonNull<u8>,
    layout: Layout,
}

// SAFETY: each `Allocation` owns a unique host heap allocation protected by
// `CountingMemory`'s `Mutex` until freed or dropped.
unsafe impl Send for Allocation {}

struct CountingMemory {
    root: PhysFrame,
    next_phys: AtomicUsize,
    tables: Mutex<BTreeMap<usize, NonNull<u8>>>,
    frames: Mutex<BTreeMap<usize, Allocation>>,
    ptr_to_phys: Mutex<BTreeMap<usize, (usize, usize)>>,
    root_table_calls: AtomicUsize,
    table_pointer_calls: AtomicUsize,
    table_allocations: AtomicUsize,
    shootdowns: Mutex<Vec<(usize, usize)>>,
    local_invalidations: Mutex<Vec<(usize, usize)>>,
    shootdown_seen: AtomicBool,
    freed_before_shootdown: AtomicUsize,
    freed_frames: AtomicUsize,
}

// SAFETY: `tables` and `frames` store exclusive heap allocations behind
// `Mutex`es and only hand out pointers while live.
unsafe impl Send for CountingMemory {}
// SAFETY: all interior state is synchronized by atomics or `Mutex`es.
unsafe impl Sync for CountingMemory {}

impl CountingMemory {
    fn new() -> Self {
        let next_phys = AtomicUsize::new(0x0010_0000);
        let layout = frame_layout();
        // SAFETY: `layout` has non-zero size and 4 KiB alignment.
        let root_ptr =
            NonNull::new(unsafe { alloc_zeroed(layout) }).expect("root table allocation failed");
        let root_phys = next_phys.fetch_add(PAGE, Ordering::Relaxed);
        let mut tables = BTreeMap::new();
        tables.insert(root_phys, root_ptr);
        let mut ptr_to_phys = BTreeMap::new();
        ptr_to_phys.insert(root_ptr.addr().get(), (root_phys, PAGE));
        let root = PhysFrame::from_start_address(PhysAddr::new(root_phys as u64))
            .expect("4 KiB aligned root frame");
        Self {
            root,
            next_phys,
            tables: Mutex::new(tables),
            frames: Mutex::new(BTreeMap::new()),
            ptr_to_phys: Mutex::new(ptr_to_phys),
            root_table_calls: AtomicUsize::new(0),
            table_pointer_calls: AtomicUsize::new(0),
            table_allocations: AtomicUsize::new(0),
            shootdowns: Mutex::new(Vec::new()),
            local_invalidations: Mutex::new(Vec::new()),
            shootdown_seen: AtomicBool::new(false),
            freed_before_shootdown: AtomicUsize::new(0),
            freed_frames: AtomicUsize::new(0),
        }
    }

    fn alloc_phys(&self, layout: Layout) -> usize {
        let align = layout.align().max(PAGE);
        let span = layout.size().next_multiple_of(align);
        self.next_phys
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                let aligned = cur.next_multiple_of(align);
                aligned.checked_add(span)
            })
            .expect("synthetic physical address space exhausted")
            .next_multiple_of(align)
    }

    fn reset_counters(&self) {
        self.root_table_calls.store(0, Ordering::SeqCst);
        self.table_pointer_calls.store(0, Ordering::SeqCst);
        self.table_allocations.store(0, Ordering::SeqCst);
        self.shootdowns.lock().expect("shootdowns lock").clear();
        self.local_invalidations
            .lock()
            .expect("local invalidations lock")
            .clear();
        self.shootdown_seen.store(false, Ordering::SeqCst);
        self.freed_before_shootdown.store(0, Ordering::SeqCst);
        self.freed_frames.store(0, Ordering::SeqCst);
    }

    fn alloc_user_frame(&self) -> usize {
        let layout = frame_layout();
        // SAFETY: `layout` has non-zero size and 4 KiB alignment.
        let ptr =
            NonNull::new(unsafe { alloc_zeroed(layout) }).expect("user frame allocation failed");
        let phys = self.alloc_phys(layout);
        self.frames
            .lock()
            .expect("frames lock")
            .insert(phys, Allocation { ptr, layout });
        self.ptr_to_phys
            .lock()
            .expect("ptr_to_phys lock")
            .insert(ptr.addr().get(), (phys, layout.size()));
        phys
    }

    fn frame_pointer(&self, phys: usize) -> *mut u8 {
        if let Some(&ptr) = self.tables.lock().expect("tables lock").get(&phys) {
            self.table_pointer_calls.fetch_add(1, Ordering::Relaxed);
            return ptr.as_ptr();
        }
        let frames = self.frames.lock().expect("frames lock");
        let (&base, alloc) = frames
            .range(..=phys)
            .next_back()
            .unwrap_or_else(|| panic!("physical address {phys:#x} was never allocated"));
        let offset = phys - base;
        assert!(
            offset < alloc.layout.size(),
            "physical address {phys:#x} outside allocation"
        );
        // SAFETY: `offset < alloc.layout.size()`, staying within the same allocation.
        unsafe { alloc.ptr.as_ptr().add(offset) }
    }

    fn physical_address(&self, pointer: NonNull<u8>) -> Option<usize> {
        let addr = pointer.addr().get();
        let map = self.ptr_to_phys.lock().expect("ptr_to_phys lock");
        let (&ptr_base, &(phys_base, size)) = map.range(..=addr).next_back()?;
        let offset = addr - ptr_base;
        (offset < size).then_some(phys_base + offset)
    }

    fn take_shootdowns(&self) -> Vec<(usize, usize)> {
        core::mem::take(&mut *self.shootdowns.lock().expect("shootdowns lock"))
    }

    fn take_local_invalidations(&self) -> Vec<(usize, usize)> {
        core::mem::take(
            &mut *self
                .local_invalidations
                .lock()
                .expect("local invalidations lock"),
        )
    }
}

impl Drop for CountingMemory {
    fn drop(&mut self) {
        let layout = frame_layout();
        for (_, ptr) in core::mem::take(self.tables.get_mut().expect("tables lock")) {
            // SAFETY: every table came from `alloc_zeroed(frame_layout())`.
            unsafe { dealloc(ptr.as_ptr(), layout) };
        }
        for (_, alloc) in core::mem::take(self.frames.get_mut().expect("frames lock")) {
            // SAFETY: every frame came from `alloc_zeroed(alloc.layout)`.
            unsafe { dealloc(alloc.ptr.as_ptr(), alloc.layout) };
        }
    }
}

fn frame_layout() -> Layout {
    Layout::from_size_align(PAGE, PAGE).expect("page layout")
}

struct CountingMachine(Arc<CountingMemory>);

// SAFETY: every table and frame is a live 4 KiB-aligned host allocation kept
// until freed or dropped; `frame_pointer` returns a pointer derived from the
// original allocation and `physical_address` inverts it.
unsafe impl Machine for CountingMachine {
    fn root_table(&self) -> PhysFrame {
        self.0.root_table_calls.fetch_add(1, Ordering::Relaxed);
        self.0.root
    }

    fn allocate_table(&self) -> Option<PhysFrame> {
        let layout = frame_layout();
        // SAFETY: `layout` has non-zero size and 4 KiB alignment.
        let ptr =
            NonNull::new(unsafe { alloc_zeroed(layout) }).expect("table frame allocation failed");
        let phys = self.0.alloc_phys(layout);
        self.0.tables.lock().expect("tables lock").insert(phys, ptr);
        self.0
            .ptr_to_phys
            .lock()
            .expect("ptr_to_phys lock")
            .insert(ptr.addr().get(), (phys, PAGE));
        self.0.table_allocations.fetch_add(1, Ordering::Relaxed);
        Some(
            PhysFrame::from_start_address(PhysAddr::new(phys as u64))
                .expect("4 KiB aligned table frame"),
        )
    }

    fn frame_pointer(&self, phys: usize) -> *mut u8 {
        self.0.frame_pointer(phys)
    }

    fn physical_address(&self, pointer: NonNull<u8>) -> Option<usize> {
        self.0.physical_address(pointer)
    }

    fn allocate_frame(&self) -> Result<usize, AddressSpaceError> {
        Ok(self.0.alloc_user_frame())
    }

    fn allocate_frame_beside(&self, _phys: usize) -> Result<usize, AddressSpaceError> {
        self.allocate_frame()
    }

    fn free_frame(&self, phys: usize) {
        if !self.0.shootdown_seen.load(Ordering::Acquire) {
            self.0
                .freed_before_shootdown
                .fetch_add(1, Ordering::Relaxed);
        }
        self.0.freed_frames.fetch_add(1, Ordering::Relaxed);
        let alloc = self
            .0
            .frames
            .lock()
            .expect("frames lock")
            .remove(&phys)
            .unwrap_or_else(|| panic!("frame {phys:#x} was never allocated"));
        self.0
            .ptr_to_phys
            .lock()
            .expect("ptr_to_phys lock")
            .remove(&alloc.ptr.addr().get());
        // SAFETY: `alloc.ptr` came from `alloc_zeroed(alloc.layout)` and is
        // removed once.
        unsafe { dealloc(alloc.ptr.as_ptr(), alloc.layout) };
    }

    fn allocate_run(&self, layout: Layout) -> Result<usize, AddressSpaceError> {
        // SAFETY: `layout` has non-zero size.
        let ptr = NonNull::new(unsafe { alloc_zeroed(layout) }).expect("run allocation failed");
        let phys = self.0.alloc_phys(layout);
        self.0
            .frames
            .lock()
            .expect("frames lock")
            .insert(phys, Allocation { ptr, layout });
        self.0
            .ptr_to_phys
            .lock()
            .expect("ptr_to_phys lock")
            .insert(ptr.addr().get(), (phys, layout.size()));
        Ok(phys)
    }

    fn free_run(&self, phys: usize, _layout: Layout) {
        self.free_frame(phys);
    }

    fn current_owner(&self) -> MemoryOwner {
        MemoryOwner::NONE
    }

    fn invalidate_local(&self, range: VirtRange) {
        self.0
            .local_invalidations
            .lock()
            .expect("local invalidations lock")
            .push((range.start.raw(), range.byte_len));
    }

    fn shootdown(&self, range: VirtRange) {
        self.0.shootdown_seen.store(true, Ordering::Release);
        self.0
            .shootdowns
            .lock()
            .expect("shootdowns lock")
            .push((range.start.raw(), range.byte_len));
    }
}

fn fresh() -> (Arc<CountingMemory>, X86UserAddressSpace<CountingMachine>) {
    let memory = Arc::new(CountingMemory::new());
    let space = X86UserAddressSpace::new(CountingMachine(Arc::clone(&memory)), 4);
    (memory, space)
}

#[test]
fn unmap_range_walks_each_leaf_table_once_per_block_in_both_passes() {
    let (memory, space) = fresh();
    // Reserve 3 full 2 MiB blocks, then commit 516 pages starting at slot 510
    // of block 0 so the unmap crosses two 2 MiB boundaries into block 1 and
    // block 2 (2 + 512 + 2 = 516 pages across 3 level-1 tables).
    let reservation = space.reserve(3 * 512 * PAGE).expect("reserve 3 blocks");
    let subrange = VirtRange::new(
        VirtAddr::new(reservation.start.raw() + 510 * PAGE),
        516 * PAGE,
    );
    space.commit(subrange, RW).expect("commit 516 pages");

    memory.reset_counters();
    space.decommit(subrange).expect("decommit 516 pages");

    assert_eq!(
        memory.freed_before_shootdown.load(Ordering::SeqCst),
        0,
        "frames must not be freed before the shootdown completes"
    );
    assert_eq!(memory.freed_frames.load(Ordering::SeqCst), 516);
    assert_eq!(
        memory.take_shootdowns(),
        [(subrange.start.raw(), subrange.byte_len)]
    );
    assert_eq!(
        memory.take_local_invalidations(),
        [(subrange.start.raw(), subrange.byte_len)]
    );
    // One CR3 read per pass (2 total), instead of 2 * 516 = 1032.
    assert_eq!(memory.root_table_calls.load(Ordering::SeqCst), 2);
    // Each pass translates P4 once (1 lookup) and descends P3 -> P2 -> P1
    // once per 2 MiB block (3 blocks * 3 levels = 9 lookups): 20 total,
    // instead of 4 * 516 * 2 = 4128.
    assert_eq!(memory.table_pointer_calls.load(Ordering::SeqCst), 20);

    for offset in [0, PAGE, 2 * PAGE, 513 * PAGE, 514 * PAGE, 515 * PAGE] {
        assert_eq!(
            space.translate(VirtAddr::new(subrange.start.raw() + offset)),
            Translation::Reserved
        );
    }
    space.release(reservation).expect("release");
}

#[test]
fn demand_commit_unmap_shoots_down_only_touched_span() {
    let (memory, space) = fresh();
    // 1. An untouched demand-commit region across 2 blocks emits no shootdown.
    let untouched = space.reserve(600 * PAGE).expect("reserve untouched");
    space
        .prepare_demand_commit(untouched, RW)
        .expect("prepare untouched");
    memory.reset_counters();
    space
        .end_demand_commit(untouched, untouched)
        .expect("end untouched");
    assert!(memory.take_shootdowns().is_empty());
    assert!(memory.take_local_invalidations().is_empty());
    assert_eq!(memory.freed_frames.load(Ordering::SeqCst), 0);
    // Only pass 1 ran: 1 CR3 read and 2 block walks (1 + 2 * 3 = 7).
    assert_eq!(memory.root_table_calls.load(Ordering::SeqCst), 1);
    assert_eq!(memory.table_pointer_calls.load(Ordering::SeqCst), 7);
    space.release(untouched).expect("release untouched");

    // 2. A demand-commit region with only 4 pages faulted in at the top (in
    // block 1) invalidates and shoots down only those 4 pages, and pass 2 only
    // walks block 1.
    let sparse = space.reserve(600 * PAGE).expect("reserve sparse");
    space
        .prepare_demand_commit(sparse, RW)
        .expect("prepare sparse");
    let touched_start = sparse.start.raw() + 590 * PAGE;
    for page in 0..4 {
        let frame_phys = memory.alloc_user_frame();
        let frame = NonNull::new(memory.frame_pointer(frame_phys)).expect("non-null frame");
        space
            .commit_demand_page(VirtAddr::new(touched_start + page * PAGE), frame, RW)
            .expect("commit demand page");
    }

    memory.reset_counters();
    space
        .end_demand_commit(sparse, sparse)
        .expect("end sparse demand commit");

    assert_eq!(memory.freed_before_shootdown.load(Ordering::SeqCst), 0);
    assert_eq!(memory.freed_frames.load(Ordering::SeqCst), 4);
    assert_eq!(memory.take_shootdowns(), [(touched_start, 4 * PAGE)]);
    assert_eq!(
        memory.take_local_invalidations(),
        [(touched_start, 4 * PAGE)]
    );
    // Pass 1 walked 2 blocks (1 + 2 * 3 = 7), pass 2 walked only the 1 block
    // containing `touched_start..touched_start + 4 * PAGE` (1 + 1 * 3 = 4).
    assert_eq!(memory.root_table_calls.load(Ordering::SeqCst), 2);
    assert_eq!(memory.table_pointer_calls.load(Ordering::SeqCst), 11);
    space.release(sparse).expect("release sparse");
}

#[test]
fn decommit_skips_unallocated_leaf_table_blocks() {
    let (memory, space) = fresh();
    let reservation = space.reserve(3 * 512 * PAGE).expect("reserve 3 blocks");
    let first = VirtRange::new(reservation.start, 2 * PAGE);
    let last = VirtRange::new(
        VirtAddr::new(reservation.start.raw() + 2 * 512 * PAGE),
        2 * PAGE,
    );
    space.commit(first, RW).expect("commit block 0");
    space.commit(last, RW).expect("commit block 2");

    memory.reset_counters();
    space
        .decommit_committed_subranges(reservation)
        .expect("decommit sparse subranges");

    assert_eq!(memory.table_allocations.load(Ordering::SeqCst), 0);
    assert_eq!(memory.freed_before_shootdown.load(Ordering::SeqCst), 0);
    assert_eq!(memory.freed_frames.load(Ordering::SeqCst), 4);
    assert_eq!(
        memory.take_shootdowns(),
        [
            (first.start.raw(), first.byte_len),
            (last.start.raw(), last.byte_len),
        ]
    );
    assert_eq!(space.translate(first.start), Translation::Reserved);
    assert_eq!(space.translate(last.start), Translation::Reserved);
    space.release(reservation).expect("release");
}

#[test]
fn commit_walks_each_leaf_table_once_per_block_without_local_tlb_invalidation() {
    let (memory, space) = fresh();
    let reservation = space.reserve(3 * 512 * PAGE).expect("reserve 3 blocks");
    let subrange = VirtRange::new(
        VirtAddr::new(reservation.start.raw() + 510 * PAGE),
        516 * PAGE,
    );
    // Warm the intermediate tables once, then decommit so the commit under
    // test exercises the steady-state 2 MiB block walk without counting table
    // allocation lookups.
    space.commit(subrange, RW).expect("warmup commit");
    space.decommit(subrange).expect("warmup decommit");

    memory.reset_counters();
    space.commit(subrange, RW).expect("commit 516 pages");

    // One CR3 read across all 516 pages, instead of 516.
    assert_eq!(memory.root_table_calls.load(Ordering::SeqCst), 1);
    // P4 translated once (1) + P3/P2/P1 descended once per 2 MiB block
    // (3 * 3 = 9): 10 lookups instead of 4 * 516 = 2064.
    assert_eq!(memory.table_pointer_calls.load(Ordering::SeqCst), 10);
    // All 516 leaves went from not-present (P=0) to present (P=1): neither
    // local INVLPG nor remote shootdown is needed on x86-64.
    assert!(memory.take_local_invalidations().is_empty());
    assert!(memory.take_shootdowns().is_empty());

    space.decommit(subrange).expect("decommit");
    space.release(reservation).expect("release");
}
