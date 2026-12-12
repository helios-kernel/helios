//! Host and Miri verification suite for [`Aarch64UserAddressSpace`].
//!
//! Exercises mapping, permission narrowing/widening (including BTI `GP`, `PXN`,
//! `AP`, and MTE `TAGGED`), unmapping, demand-zero / demand-commit, swap PTE
//! encode/decode and lifecycle, copy-on-write, relocation, device/memory
//! substitution, kernel tagged-view / MMIO walks, and multi-threaded lock-free
//! races over a strict-provenance host [`Machine`] test double.

use std::alloc::{Layout, alloc, alloc_zeroed, dealloc};
use std::collections::BTreeMap;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use helios_aarch64_vmm::{
    AP_KERNEL_RO, AP_KERNEL_RW, AP_MASK, ATTR_INDEX_MASK, Aarch64UserAddressSpace,
    BLOCK_DESCRIPTOR, COW_BIT, DEMAND_ZERO_BIT, GP, Machine, PAGE, PAGE_ATTR_DEVICE_INDEX,
    PAGE_ATTR_INDEX_SHIFT, PAGE_ATTR_NORMAL_INDEX, PAGE_ATTR_NORMAL_NC_INDEX,
    PAGE_ATTR_NORMAL_TAGGED_INDEX, PAGE_DESCRIPTOR, PT_ADDR_MASK, PXN, PageTable, SWAP_MARKER,
    SWAP_TOKEN_SHIFT, TABLE_DESCRIPTOR, TAGGED_HHDM_BASE, USER_VA_BASE, USER_VA_END, UXN, VALID,
    demand_zero_descriptor, is_demand_zero_descriptor, swap_descriptor, swap_descriptor_token,
};
use helios_hal::boot::{BootMemoryKind, BootMemoryMap, BootMemoryRegion};
use helios_hal::cpu::ProcessorId;
use helios_hal::device::{DeviceRegion, DeviceRegionAttributes, DmaPlacement, MemoryKind};
use helios_hal::iommu::PhysicalRange;
use helios_hal::vmm::{
    AddressSpace, AddressSpaceError, PageAge, PageFlags, SwapToken, Translation, VirtAddr,
    VirtRange,
};
use helios_kernel::{MemoryOwner, WriteFaultAction};

struct TestInterruptMask;

impl helios_hal::critical_section::LocalInterruptMask for TestInterruptMask {
    fn mask() -> bool {
        false
    }

    unsafe fn restore(was_enabled: bool) {
        debug_assert!(!was_enabled);
    }
}

helios_hal::critical_section::set_local_interrupt_mask_impl!(TestInterruptMask);

#[unsafe(no_mangle)]
extern "Rust" fn helios_current_processor() -> ProcessorId {
    ProcessorId::new(0)
}

const RO: PageFlags = PageFlags::READ;
const RW: PageFlags = PageFlags::READ.union(PageFlags::WRITE);
const RX: PageFlags = PageFlags::READ.union(PageFlags::EXECUTE);
const RWX: PageFlags = PageFlags::READ
    .union(PageFlags::WRITE)
    .union(PageFlags::EXECUTE);
const RW_TAGGED: PageFlags = PageFlags::READ
    .union(PageFlags::WRITE)
    .union(PageFlags::TAGGED);

fn token(raw: u32) -> SwapToken {
    SwapToken::new(raw).expect("non-zero swap token")
}

struct OwnedTable {
    ptr: *mut PageTable,
}

// SAFETY: `PageTable` holds `AtomicU64` entries accessed only via synchronized
// or atomic operations; ownership of the heap allocation moves with `HostState`.
unsafe impl Send for OwnedTable {}
// SAFETY: concurrent table walks only use atomic loads/stores on individual slots.
unsafe impl Sync for OwnedTable {}

struct FrameAlloc {
    ptr: NonNull<u8>,
    layout: Layout,
    external: bool,
}

// SAFETY: frame allocations are tracked under `HostState`'s mutex and accessed
// only while live.
unsafe impl Send for FrameAlloc {}
// SAFETY: frame pointers are synchronized by the address space's locks / TLB protocol.
unsafe impl Sync for FrameAlloc {}

struct HostState {
    root_phys: usize,
    next_phys: AtomicUsize,
    tables: Mutex<BTreeMap<usize, OwnedTable>>,
    frames: Mutex<BTreeMap<usize, FrameAlloc>>,
    addr_to_phys: Mutex<BTreeMap<usize, usize>>,
    owner: AtomicU64,
    bti: AtomicBool,
    tags_checking: AtomicBool,
    tlb_flushes: Mutex<Vec<(usize, usize)>>,
    sparse_flushes: Mutex<Vec<Vec<usize>>>,
    icache_syncs: AtomicUsize,
    fail_frame_after: AtomicUsize,
    fail_table_after: AtomicUsize,
}

impl HostState {
    fn new(bti: bool, tags_checking: bool) -> Arc<Self> {
        let root_phys = 0x0010_0000;
        let root_ptr = Box::into_raw(Box::new(PageTable::new()));
        let mut tables = BTreeMap::new();
        tables.insert(root_phys, OwnedTable { ptr: root_ptr });
        Arc::new(Self {
            root_phys,
            next_phys: AtomicUsize::new(root_phys + PAGE),
            tables: Mutex::new(tables),
            frames: Mutex::new(BTreeMap::new()),
            addr_to_phys: Mutex::new(BTreeMap::new()),
            owner: AtomicU64::new(7),
            bti: AtomicBool::new(bti),
            tags_checking: AtomicBool::new(tags_checking),
            tlb_flushes: Mutex::new(Vec::new()),
            sparse_flushes: Mutex::new(Vec::new()),
            icache_syncs: AtomicUsize::new(0),
            fail_frame_after: AtomicUsize::new(usize::MAX),
            fail_table_after: AtomicUsize::new(usize::MAX),
        })
    }

    fn alloc_phys(&self, size: usize, align: usize) -> usize {
        let mut current = self.next_phys.load(Ordering::Relaxed);
        loop {
            let aligned = (current + align - 1) & !(align - 1);
            let next = aligned + size;
            match self.next_phys.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return aligned,
                Err(observed) => current = observed,
            }
        }
    }

    fn alloc_backing(&self, layout: Layout, zeroed: bool, external: bool) -> (usize, NonNull<u8>) {
        let raw = if zeroed {
            // SAFETY: `layout` is non-zero and page-aligned.
            unsafe { alloc_zeroed(layout) }
        } else {
            // SAFETY: `layout` is non-zero and page-aligned.
            unsafe { alloc(layout) }
        };
        let ptr = NonNull::new(raw).expect("host allocation failed");
        let phys = self.alloc_phys(layout.size(), layout.align());
        self.addr_to_phys
            .lock()
            .expect("addr map")
            .insert(ptr.addr().get(), phys);
        self.frames.lock().expect("frames map").insert(
            phys,
            FrameAlloc {
                ptr,
                layout,
                external,
            },
        );
        (phys, ptr)
    }

    fn alloc_external_range(&self, pages: usize) -> PhysicalRange {
        let bytes = pages * PAGE;
        let layout = Layout::from_size_align(bytes, PAGE).expect("external layout");
        let (phys, _) = self.alloc_backing(layout, true, true);
        PhysicalRange::new(phys as u64, bytes as u64)
    }

    fn free_external_range(&self, range: PhysicalRange) {
        let phys = range.start as usize;
        let record = self
            .frames
            .lock()
            .expect("frames map")
            .remove(&phys)
            .expect("external range must still be live");
        assert!(record.external, "expected external range");
        self.addr_to_phys
            .lock()
            .expect("addr map")
            .remove(&record.ptr.addr().get());
        // SAFETY: `record.ptr` was allocated with `record.layout`.
        unsafe { dealloc(record.ptr.as_ptr(), record.layout) };
    }

    fn live_user_frames(&self) -> usize {
        self.frames
            .lock()
            .expect("frames map")
            .values()
            .filter(|rec| !rec.external)
            .count()
    }

    fn take_tlb_flushes(&self) -> Vec<(usize, usize)> {
        core::mem::take(&mut *self.tlb_flushes.lock().expect("tlb_flushes"))
    }

    fn take_sparse_flushes(&self) -> Vec<Vec<usize>> {
        core::mem::take(&mut *self.sparse_flushes.lock().expect("sparse_flushes"))
    }

    fn icache_sync_count(&self) -> usize {
        self.icache_syncs.load(Ordering::Acquire)
    }

    fn table_ptr(&self, phys: usize) -> *mut PageTable {
        self.tables
            .lock()
            .expect("tables map")
            .get(&phys)
            .unwrap_or_else(|| panic!("unknown table phys {phys:#x}"))
            .ptr
    }

    fn raw_leaf(&self, virt: usize) -> Option<u64> {
        let mut table = self.table_ptr(self.root_phys);
        for shift in [39, 30, 21] {
            let idx = (virt >> shift) & 0x1ff;
            // SAFETY: `table` is a live `PageTable` owned by `self` and `idx < 512`.
            let slot = unsafe { PageTable::slot_ptr(table, idx) };
            // SAFETY: `slot` is an aligned `AtomicU64` descriptor in a live table.
            let entry = unsafe { &*slot }.load(Ordering::Acquire);
            if entry & 0b11 != TABLE_DESCRIPTOR {
                return None;
            }
            table = self.table_ptr((entry & PT_ADDR_MASK) as usize);
        }
        let l3_idx = (virt >> 12) & 0x1ff;
        // SAFETY: `table` is a live L3 `PageTable` and `l3_idx < 512`.
        let slot = unsafe { PageTable::slot_ptr(table, l3_idx) };
        // SAFETY: `slot` is an aligned `AtomicU64` descriptor in a live table.
        Some(unsafe { &*slot }.load(Ordering::Acquire))
    }

    fn raw_l2(&self, virt: usize) -> Option<u64> {
        let mut table = self.table_ptr(self.root_phys);
        for shift in [39, 30] {
            let idx = (virt >> shift) & 0x1ff;
            // SAFETY: `table` is a live `PageTable` owned by `self` and `idx < 512`.
            let slot = unsafe { PageTable::slot_ptr(table, idx) };
            // SAFETY: `slot` is an aligned `AtomicU64` descriptor in a live table.
            let entry = unsafe { &*slot }.load(Ordering::Acquire);
            if entry & 0b11 != TABLE_DESCRIPTOR {
                return None;
            }
            table = self.table_ptr((entry & PT_ADDR_MASK) as usize);
        }
        let l2_idx = (virt >> 21) & 0x1ff;
        // SAFETY: `table` is a live L2 `PageTable` and `l2_idx < 512`.
        let slot = unsafe { PageTable::slot_ptr(table, l2_idx) };
        // SAFETY: `slot` is an aligned `AtomicU64` descriptor in a live table.
        Some(unsafe { &*slot }.load(Ordering::Acquire))
    }

    fn frame_ptr_for(&self, phys: usize) -> *mut u8 {
        let frames = self.frames.lock().expect("frames map");
        if let Some(rec) = frames.get(&phys) {
            return rec.ptr.as_ptr();
        }
        // Support offsets within a multi-page run or external range.
        for (&base, rec) in frames.range(..=phys).rev() {
            let end = base + rec.layout.size();
            if phys < end {
                let delta = phys - base;
                // SAFETY: `delta < rec.layout.size()`, staying within the live allocation.
                return unsafe { rec.ptr.as_ptr().add(delta) };
            }
        }
        panic!("unknown physical address {phys:#x}");
    }

    fn write_frame_byte(&self, phys: usize, offset: usize, value: u8) {
        assert!(offset < PAGE);
        let ptr = self.frame_ptr_for(phys);
        // SAFETY: `phys` is a live `PAGE`-byte frame and `offset < PAGE`.
        let slot = unsafe { ptr.add(offset) };
        // SAFETY: `slot` points to a writable byte inside the live frame.
        unsafe { slot.write(value) };
    }

    fn read_frame_byte(&self, phys: usize, offset: usize) -> u8 {
        assert!(offset < PAGE);
        let ptr = self.frame_ptr_for(phys);
        // SAFETY: `phys` is a live `PAGE`-byte frame and `offset < PAGE`.
        let slot = unsafe { ptr.add(offset) };
        // SAFETY: `slot` points to an initialized byte inside the live frame.
        unsafe { slot.read() }
    }
}

impl Drop for HostState {
    fn drop(&mut self) {
        for (_, table) in core::mem::take(self.tables.get_mut().expect("tables")) {
            // SAFETY: every table pointer came from `Box::into_raw(Box::new(PageTable::new()))`.
            unsafe { drop(Box::from_raw(table.ptr)) };
        }
        for (_, rec) in core::mem::take(self.frames.get_mut().expect("frames")) {
            // SAFETY: every frame pointer came from `alloc` / `alloc_zeroed` with `rec.layout`.
            unsafe { dealloc(rec.ptr.as_ptr(), rec.layout) };
        }
    }
}

#[derive(Clone)]
struct HostMachine(Arc<HostState>);

// SAFETY: `HostState` preserves full pointer provenance for every table and
// frame allocation, keeps all table frames alive until `HostState` drops, and
// checks `physical_address` via the exact allocation address table.
unsafe impl Machine for HostMachine {
    fn root_table(&self) -> usize {
        self.0.root_phys
    }

    fn allocate_table(&self) -> Option<usize> {
        let mut remaining = self.0.fail_table_after.load(Ordering::Acquire);
        loop {
            if remaining == 0 {
                return None;
            }
            if remaining == usize::MAX {
                break;
            }
            match self.0.fail_table_after.compare_exchange_weak(
                remaining,
                remaining - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => remaining = observed,
            }
        }
        let phys = self.0.alloc_phys(PAGE, PAGE);
        let ptr = Box::into_raw(Box::new(PageTable::new()));
        self.0
            .tables
            .lock()
            .expect("tables map")
            .insert(phys, OwnedTable { ptr });
        Some(phys)
    }

    fn table_pointer(&self, phys: usize) -> *mut PageTable {
        self.0.table_ptr(phys)
    }

    fn frame_pointer(&self, phys: usize) -> *mut u8 {
        self.0.frame_ptr_for(phys)
    }

    fn physical_address(&self, pointer: NonNull<u8>) -> Option<usize> {
        self.0
            .addr_to_phys
            .lock()
            .expect("addr map")
            .get(&pointer.addr().get())
            .copied()
    }

    fn allocate_frame(&self) -> Result<usize, AddressSpaceError> {
        let mut remaining = self.0.fail_frame_after.load(Ordering::Acquire);
        loop {
            if remaining == 0 {
                return Err(AddressSpaceError::OutOfFrames);
            }
            if remaining == usize::MAX {
                break;
            }
            match self.0.fail_frame_after.compare_exchange_weak(
                remaining,
                remaining - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => remaining = observed,
            }
        }
        let layout = Layout::from_size_align(PAGE, PAGE).expect("page layout");
        let (phys, _) = self.0.alloc_backing(layout, true, false);
        Ok(phys)
    }

    fn allocate_frame_uninit(&self) -> Result<usize, AddressSpaceError> {
        self.allocate_frame()
    }

    fn allocate_frame_beside(&self, _phys: usize) -> Result<usize, AddressSpaceError> {
        self.allocate_frame()
    }

    fn free_frame(&self, phys: usize) {
        let rec = self
            .0
            .frames
            .lock()
            .expect("frames map")
            .remove(&phys)
            .unwrap_or_else(|| panic!("double-free or unknown frame {phys:#x}"));
        assert!(
            !rec.external,
            "address space attempted to free an external/substituted frame {phys:#x}"
        );
        assert_eq!(rec.layout.size(), PAGE);
        self.0
            .addr_to_phys
            .lock()
            .expect("addr map")
            .remove(&rec.ptr.addr().get());
        // SAFETY: `rec.ptr` was allocated with `rec.layout`.
        unsafe { dealloc(rec.ptr.as_ptr(), rec.layout) };
    }

    fn allocate_run(&self, layout: Layout) -> Result<usize, AddressSpaceError> {
        let (phys, _) = self.0.alloc_backing(layout, true, false);
        Ok(phys)
    }

    fn free_run(&self, phys: usize, layout: Layout) {
        let rec = self
            .0
            .frames
            .lock()
            .expect("frames map")
            .remove(&phys)
            .unwrap_or_else(|| panic!("double-free or unknown run {phys:#x}"));
        assert_eq!(rec.layout, layout, "free_run layout mismatch");
        self.0
            .addr_to_phys
            .lock()
            .expect("addr map")
            .remove(&rec.ptr.addr().get());
        // SAFETY: `rec.ptr` was allocated with `rec.layout`.
        unsafe { dealloc(rec.ptr.as_ptr(), rec.layout) };
    }

    fn current_owner(&self) -> MemoryOwner {
        MemoryOwner::new(self.0.owner.load(Ordering::Acquire))
    }

    fn bti_enabled(&self) -> bool {
        self.0.bti.load(Ordering::Acquire)
    }

    fn allocation_tags_checking(&self) -> bool {
        self.0.tags_checking.load(Ordering::Acquire)
    }

    fn make_instructions_coherent(&self, _ptr: *const u8, _len: usize) {
        self.0.icache_syncs.fetch_add(1, Ordering::AcqRel);
    }

    fn barrier_before_descriptor_write(&self) {}
    fn barrier_after_table_write(&self) {}
    fn barrier_after_descriptor_write(&self) {}

    fn flush_tlb_pages(&self, start: usize, pages: usize) {
        if pages != 0 {
            self.0
                .tlb_flushes
                .lock()
                .expect("tlb_flushes")
                .push((start, pages));
        }
    }

    fn flush_tlb_sparse(&self, pages: &[usize]) {
        if !pages.is_empty() {
            self.0
                .sparse_flushes
                .lock()
                .expect("sparse_flushes")
                .push(pages.to_vec());
        }
    }
}

#[test]
fn commit_permissions_bti_mte_and_release() {
    let state = HostState::new(true, false);
    let space = Aarch64UserAddressSpace::new(HostMachine(Arc::clone(&state)));

    let range = space.reserve(4 * PAGE).expect("reserve");
    assert!(range.start.raw() >= USER_VA_BASE && range.end().raw() <= USER_VA_END);
    assert_eq!(space.translate(range.start), Translation::Reserved);

    // Empty flags and TAGGED (when MTE checking is off) are refused.
    assert_eq!(
        space.commit(VirtRange::new(range.start, PAGE), PageFlags::empty()),
        Err(AddressSpaceError::InvalidFlags)
    );
    assert_eq!(
        space.commit(VirtRange::new(range.start, PAGE), RW_TAGGED),
        Err(AddressSpaceError::InvalidFlags)
    );

    let p0 = VirtRange::new(range.start, PAGE);
    let p1 = VirtRange::new(VirtAddr::new(range.start.raw() + PAGE), PAGE);
    let p2 = VirtRange::new(VirtAddr::new(range.start.raw() + 2 * PAGE), PAGE);
    let p3 = VirtRange::new(VirtAddr::new(range.start.raw() + 3 * PAGE), PAGE);

    space.commit(p0, RO).expect("commit RO");
    space.commit(p1, RW).expect("commit RW");
    space.commit(p2, RX).expect("commit RX");
    // Enable MTE tag checking and commit a TAGGED page.
    state.tags_checking.store(true, Ordering::Release);
    space.commit(p3, RW_TAGGED).expect("commit TAGGED");

    let e0 = state.raw_leaf(p0.start.raw()).expect("p0 leaf");
    assert_eq!(e0 & PAGE_DESCRIPTOR, PAGE_DESCRIPTOR);
    assert_eq!(e0 & AP_MASK, AP_KERNEL_RO);
    assert_ne!(e0 & PXN, 0);
    assert_ne!(e0 & UXN, 0);
    assert_eq!(e0 & GP, 0);
    assert_eq!(
        (e0 & ATTR_INDEX_MASK) >> PAGE_ATTR_INDEX_SHIFT,
        PAGE_ATTR_NORMAL_INDEX
    );

    let e1 = state.raw_leaf(p1.start.raw()).expect("p1 leaf");
    assert_eq!(e1 & AP_MASK, AP_KERNEL_RW);
    assert_ne!(e1 & PXN, 0);
    assert_eq!(e1 & GP, 0);

    let e2 = state.raw_leaf(p2.start.raw()).expect("p2 leaf");
    assert_eq!(e2 & AP_MASK, AP_KERNEL_RO);
    assert_eq!(e2 & PXN, 0);
    assert_ne!(e2 & UXN, 0);
    assert_ne!(e2 & GP, 0, "BTI enabled must set GP on executable leaf");

    let e3 = state.raw_leaf(p3.start.raw()).expect("p3 leaf");
    assert_eq!(
        (e3 & ATTR_INDEX_MASK) >> PAGE_ATTR_INDEX_SHIFT,
        PAGE_ATTR_NORMAL_TAGGED_INDEX
    );
    assert_eq!(space.owned_resident_bytes(7), (4 * PAGE) as u64);
    assert!(space.is_page_present(p2.start));
    assert_eq!(
        space.classify_write_fault(p1.start),
        WriteFaultAction::StaleTlb
    );
    assert_eq!(
        space.classify_write_fault(p0.start),
        WriteFaultAction::Unhandled
    );

    // Disable BTI and verify RX does not set GP.
    state.bti.store(false, Ordering::Release);
    space.protect(p2, RX).expect("re-protect RX without BTI");
    let e2_nobti = state.raw_leaf(p2.start.raw()).expect("p2 leaf");
    assert_eq!(e2_nobti & PXN, 0);
    assert_eq!(e2_nobti & GP, 0, "BTI disabled must clear GP");

    space.release(range).expect("release");
    assert_eq!(state.live_user_frames(), 0);
    assert_eq!(space.translate(range.start), Translation::Unmapped);

    // Releasing pushes the range back to the free list for reuse.
    let reused = space.reserve(4 * PAGE).expect("reuse reservation");
    assert_eq!(reused, range);
    space.release(reused).expect("release reused");
}

#[test]
fn protect_narrowing_and_widening_transitions() {
    let state = HostState::new(true, false);
    let space = Aarch64UserAddressSpace::new(HostMachine(Arc::clone(&state)));

    let range = space.reserve(2 * PAGE).expect("reserve");
    space.commit(range, RWX).expect("commit RWX");
    let _ = state.take_tlb_flushes();

    let e_rwx = state.raw_leaf(range.start.raw()).expect("leaf");
    assert_eq!(e_rwx & AP_MASK, AP_KERNEL_RW);
    assert_eq!(e_rwx & PXN, 0);
    assert_ne!(e_rwx & GP, 0);

    // Narrow RWX -> RW: loses execute & GP.
    space.protect(range, RW).expect("protect RW");
    assert_eq!(state.take_tlb_flushes(), vec![(range.start.raw(), 2)]);
    let e_rw = state.raw_leaf(range.start.raw()).expect("leaf");
    assert_eq!(e_rw & AP_MASK, AP_KERNEL_RW);
    assert_ne!(e_rw & PXN, 0);
    assert_eq!(e_rw & GP, 0);

    // Narrow RW -> RO: loses write.
    space.protect(range, RO).expect("protect RO");
    let e_ro = state.raw_leaf(range.start.raw()).expect("leaf");
    assert_eq!(e_ro & AP_MASK, AP_KERNEL_RO);
    assert_ne!(e_ro & PXN, 0);
    assert_eq!(e_ro & GP, 0);

    // Widen RO -> RX: gains execute + GP while staying read-only.
    space.protect(range, RX).expect("protect RX");
    let e_rx = state.raw_leaf(range.start.raw()).expect("leaf");
    assert_eq!(e_rx & AP_MASK, AP_KERNEL_RO);
    assert_eq!(e_rx & PXN, 0);
    assert_ne!(e_rx & GP, 0);

    // Narrow RX -> RO: clears GP and restores PXN.
    space.protect(range, RO).expect("protect back to RO");
    let e_ro2 = state.raw_leaf(range.start.raw()).expect("leaf");
    assert_eq!(e_ro2 & AP_MASK, AP_KERNEL_RO);
    assert_ne!(e_ro2 & PXN, 0);
    assert_eq!(e_ro2 & GP, 0);

    space.decommit(range).expect("decommit");
    assert_eq!(state.live_user_frames(), 0);
    space.release(range).expect("release");
}

#[test]
fn partial_commit_and_table_exhaustion_rollback_cleanly() {
    let state = HostState::new(false, false);
    let space = Aarch64UserAddressSpace::new(HostMachine(Arc::clone(&state)));

    let range = space.reserve(4 * PAGE).expect("reserve");

    // Exhaust frames after 2 pages: first 2 pages must be unmapped, flushed, & freed.
    let _ = state.take_sparse_flushes();
    state.fail_frame_after.store(2, Ordering::Release);
    assert_eq!(space.commit(range, RW), Err(AddressSpaceError::OutOfFrames));
    assert_eq!(state.live_user_frames(), 0);
    assert_eq!(
        state.take_sparse_flushes(),
        vec![vec![range.start.raw(), range.start.raw() + PAGE]]
    );
    for i in 0..4 {
        assert!(!space.is_page_present(VirtAddr::new(range.start.raw() + i * PAGE)));
    }
    state.fail_frame_after.store(usize::MAX, Ordering::Release);

    // Exhaust table allocation across a 2 MiB boundary so page 0 maps into the
    // existing L3 table and page 1 fails with PageTableExhausted, rolling page 0 back.
    let big = space.reserve(4 * 1024 * 1024).expect("reserve 4 MiB");
    let boundary = (big.start.raw() + 2 * 1024 * 1024) & !(2 * 1024 * 1024 - 1);
    let straddle = VirtRange::new(VirtAddr::new(boundary - PAGE), 2 * PAGE);
    state.fail_table_after.store(0, Ordering::Release);
    assert_eq!(
        space.commit(straddle, RW),
        Err(AddressSpaceError::PageTableExhausted)
    );
    assert_eq!(state.live_user_frames(), 0);
    assert!(!space.is_page_present(straddle.start));
    state.fail_table_after.store(usize::MAX, Ordering::Release);

    space.release(big).expect("release big");
    space.release(range).expect("release range");
    assert_eq!(state.live_user_frames(), 0);
}

#[test]
fn demand_zero_and_demand_commit_lifecycle() {
    let state = HostState::new(true, false);
    let space = Aarch64UserAddressSpace::new(HostMachine(Arc::clone(&state)));

    let range = space.reserve(3 * PAGE).expect("reserve");
    space
        .ensure_demand_zero_subranges(range, RX)
        .expect("demand-zero RX");
    assert_eq!(state.live_user_frames(), 0);
    assert_eq!(space.owned_resident_bytes(7), 0);

    let p0 = range.start;
    let p1 = VirtAddr::new(range.start.raw() + PAGE);
    let raw0 = state.raw_leaf(p0.raw()).expect("dz leaf");
    assert!(is_demand_zero_descriptor(raw0));
    assert_eq!(raw0 & VALID, 0);
    assert_ne!(raw0 & DEMAND_ZERO_BIT, 0);

    // Write fault on an RX demand-zero page is rejected without allocating.
    assert_eq!(space.resolve_demand_zero_fault(p0, true, false), Ok(false));
    assert_eq!(state.live_user_frames(), 0);

    // Exec fault succeeds, syncs icache, sets GP, and materializes one frame.
    let syncs_before = state.icache_sync_count();
    assert_eq!(space.resolve_demand_zero_fault(p0, false, true), Ok(true));
    assert_eq!(state.icache_sync_count(), syncs_before + 1);
    assert_eq!(state.live_user_frames(), 1);
    let leaf0 = state.raw_leaf(p0.raw()).expect("present leaf");
    assert_ne!(leaf0 & VALID, 0);
    assert_eq!(leaf0 & PXN, 0);
    assert_ne!(leaf0 & GP, 0);

    // Re-protect remaining demand-zero page p1 from RX -> RW without flushing.
    let _ = state.take_tlb_flushes();
    space
        .protect(VirtRange::new(p1, PAGE), RW)
        .expect("protect dz page");
    assert!(state.take_tlb_flushes().is_empty());
    assert_eq!(space.resolve_demand_zero_fault(p1, false, true), Ok(false));
    assert_eq!(space.resolve_demand_zero_fault(p1, true, false), Ok(true));
    assert_eq!(state.live_user_frames(), 2);

    // Decommit skips untouched demand-zero p2 and frees materialized p0/p1.
    space.decommit_committed_subranges(range).expect("decommit");
    assert_eq!(state.live_user_frames(), 0);

    // Demand-commit (fiber stack) path.
    space
        .prepare_demand_commit(range, RW)
        .expect("prepare_demand_commit");
    let phys = space.machine().allocate_frame().expect("alloc frame");
    let frame_ptr = NonNull::new(space.machine().frame_pointer(phys)).expect("non-null");
    // Out-of-window demand commit and access-flag fault are safely refused.
    assert_eq!(
        space.commit_demand_page(VirtAddr::new(USER_VA_BASE - PAGE), frame_ptr, RW),
        Err(AddressSpaceError::NotDemandCommit)
    );
    assert!(!space.set_access_flag(VirtAddr::new(USER_VA_BASE - PAGE)));
    space
        .commit_demand_page(p1, frame_ptr, RW)
        .expect("commit_demand_page");
    assert_eq!(
        space.commit_demand_page(p1, frame_ptr, RW),
        Err(AddressSpaceError::Overlap)
    );
    space
        .end_demand_commit(range, range)
        .expect("end_demand_commit");
    assert_eq!(state.live_user_frames(), 0);
    space.release(range).expect("release");
}

#[test]
fn swap_descriptor_encoding_aging_detach_and_put_back() {
    // Pure swap descriptor encode/decode checks.
    assert_eq!(swap_descriptor_token(0), None);
    assert_eq!(swap_descriptor_token(SWAP_MARKER), None);
    assert_eq!(
        swap_descriptor_token(swap_descriptor(token(1)) | VALID),
        None
    );
    assert_eq!(
        swap_descriptor_token(demand_zero_descriptor(AP_KERNEL_RW | PXN | UXN)),
        None
    );
    assert_eq!(
        swap_descriptor_token(SWAP_MARKER | (1u64 << (SWAP_TOKEN_SHIFT + 32))),
        None
    );
    for raw in [1u32, 42, 0x00ff_ffff, u32::MAX] {
        let tok = token(raw);
        let desc = swap_descriptor(tok);
        assert_eq!(desc & VALID, 0);
        assert_eq!(swap_descriptor_token(desc), Some(tok));
        assert!(!is_demand_zero_descriptor(desc));
    }

    let state = HostState::new(true, false);
    let space = Aarch64UserAddressSpace::new(HostMachine(Arc::clone(&state)));

    let range = space.reserve(2 * PAGE).expect("reserve");
    space.commit(range, RW).expect("commit");
    let p0 = range.start;
    let p1 = VirtAddr::new(range.start.raw() + PAGE);

    // Write a marker byte into p0's backing frame.
    let phys0 = match space.translate(p0) {
        Translation::Committed { frame, .. } => frame.phys_addr(),
        other => panic!("expected committed, got {other:?}"),
    };
    state.write_frame_byte(phys0, 17, 0xA5);

    // Aging pass 1: both pages have AF set -> Hot, clears AF, flushes TLB.
    let _ = state.take_tlb_flushes();
    let mut ages = Vec::new();
    let visited = space.scan_committed_pages(7, |addr, _flags, age| {
        ages.push((addr, age));
        true
    });
    assert_eq!(visited, 2);
    assert_eq!(ages, vec![(p0, PageAge::Hot), (p1, PageAge::Hot)]);
    assert_eq!(state.take_tlb_flushes(), vec![(p0.raw(), 2)]);

    // Simulate access-flag fault on p0 only.
    assert!(space.set_access_flag(p0));
    ages.clear();
    space.scan_committed_pages(7, |addr, _flags, age| {
        ages.push((addr, age));
        true
    });
    assert_eq!(ages, vec![(p0, PageAge::Hot), (p1, PageAge::Cold)]);

    // Detach p0 and p1 in one contiguous batch.
    let _ = state.take_tlb_flushes();
    let mut detached = Vec::new();
    space.detach_pages(&[(p0, token(10)), (p1, token(11))], &mut detached);
    assert_eq!(detached.len(), 2);
    assert_eq!(state.take_tlb_flushes(), vec![(p0.raw(), 2)]);
    let page0 = detached.remove(0).expect("detach p0");
    let page1 = detached.remove(0).expect("detach p1");
    assert_eq!(space.swapped_token(p0), Some(token(10)));
    assert_eq!(space.swapped_token(p1), Some(token(11)));
    assert!(!space.is_page_present(p0));
    assert!(!space.set_access_flag(p0));
    assert_eq!(page0.bytes()[17], 0xA5);

    // Protect p0 to RX while swapped, then put it back: restored leaf gets RX + GP + icache sync.
    space
        .protect(VirtRange::new(p0, PAGE), RX)
        .expect("protect swapped");
    let syncs_before = state.icache_sync_count();
    space.put_back_page(page0).expect("put_back p0");
    assert_eq!(state.icache_sync_count(), syncs_before + 1);
    let leaf0 = state.raw_leaf(p0.raw()).expect("restored leaf");
    assert_ne!(leaf0 & VALID, 0);
    assert_eq!(leaf0 & AP_MASK, AP_KERNEL_RO);
    assert_eq!(leaf0 & PXN, 0);
    assert_ne!(leaf0 & GP, 0);
    assert_eq!(space.swapped_token(p0), None);

    // Decommit p1 while swapped: clears swap leaf and orphans token 11.
    space
        .decommit(VirtRange::new(p1, PAGE))
        .expect("decommit swapped p1");
    assert_eq!(space.swapped_token(p1), None);
    let mut orphans = Vec::new();
    space.drain_orphaned_swap_tokens(|t| orphans.push(t));
    assert_eq!(orphans, vec![token(11)]);
    // Return page1's frame through the test machine (avoids global UserMemoryPool under Miri).
    let p1_phys = space
        .machine()
        .physical_address(page1.into_frame())
        .expect("p1 phys");
    space.machine().free_frame(p1_phys);

    space.release(range).expect("release");
    assert_eq!(state.live_user_frames(), 0);
}

#[test]
fn cow_relocation_substitution_and_kernel_walks() {
    let state = HostState::new(true, true);
    let space = Aarch64UserAddressSpace::new(HostMachine(Arc::clone(&state)));

    // 1. Copy-on-Write lifecycle.
    let mut image_bytes = vec![0u8; 2 * PAGE];
    image_bytes[0] = 0x11;
    image_bytes[PAGE + 5] = 0x22;
    let image = space.create_cow_image(&image_bytes).expect("cow image");
    assert_eq!(state.live_user_frames(), 2);

    let r1 = space.reserve(2 * PAGE).expect("r1");
    let r2 = space.reserve(2 * PAGE).expect("r2");
    space.map_cow_image(r1, image, RW).expect("map r1");
    space.map_cow_image(r2, image, RW).expect("map r2");
    assert_eq!(
        space.classify_write_fault(r1.start),
        WriteFaultAction::CopyOnWrite
    );
    let cow_leaf = state.raw_leaf(r1.start.raw()).expect("cow leaf");
    assert_ne!(cow_leaf & COW_BIT, 0);
    assert_eq!(cow_leaf & AP_MASK, AP_KERNEL_RO);

    // Protect CoW mapping keeps hardware AP_KERNEL_RO + COW_BIT.
    space.protect(r1, RWX).expect("protect CoW RWX");
    let cow_rwx = state.raw_leaf(r1.start.raw()).expect("cow rwx");
    assert_ne!(cow_rwx & COW_BIT, 0);
    assert_eq!(cow_rwx & AP_MASK, AP_KERNEL_RO);
    assert_eq!(cow_rwx & PXN, 0);
    assert_ne!(cow_rwx & GP, 0);

    // Resolve CoW fault on r1 page 0: breaks into private writable frame with copied data.
    assert_eq!(space.resolve_cow_fault(r1.start), Ok(true));
    assert_eq!(state.live_user_frames(), 3);
    let broken = state.raw_leaf(r1.start.raw()).expect("broken");
    assert_eq!(broken & COW_BIT, 0);
    assert_eq!(broken & AP_MASK, AP_KERNEL_RW);
    let private_phys = (broken & PT_ADDR_MASK) as usize;
    assert_eq!(state.read_frame_byte(private_phys, 0), 0x11);
    state.write_frame_byte(private_phys, 0, 0x99);

    // Release handle while r2 still maps image: image frames stay alive until r1 & r2 release.
    space.release_cow_image(image).expect("release handle");
    assert_eq!(state.live_user_frames(), 3);
    space.release(r1).expect("release r1");
    assert_eq!(state.live_user_frames(), 2);
    space.release(r2).expect("release r2");
    assert_eq!(state.live_user_frames(), 0);

    // 2. Relocation copies data and frees old frame.
    let reloc = space.reserve(PAGE).expect("reloc");
    space.commit(reloc, RW).expect("commit reloc");
    let old_phys = match space.translate(reloc.start) {
        Translation::Committed { frame, .. } => frame.phys_addr(),
        other => panic!("unexpected {other:?}"),
    };
    state.write_frame_byte(old_phys, 123, 0x7E);
    space.relocate(reloc).expect("relocate");
    let new_phys = match space.translate(reloc.start) {
        Translation::Committed { frame, .. } => frame.phys_addr(),
        other => panic!("unexpected {other:?}"),
    };
    assert_ne!(old_phys, new_phys);
    assert_eq!(state.read_frame_byte(new_phys, 123), 0x7E);
    assert_eq!(state.live_user_frames(), 1);

    // 3. Device substitution preserves MAIR attribute index across protect, restore & withdraw.
    let ext = state.alloc_external_range(1);
    let dev = DeviceRegion {
        physical: ext,
        attributes: DeviceRegionAttributes {
            kind: MemoryKind::Device,
            writable: true,
            prefetchable: false,
        },
    };
    space.substitute_device(reloc, dev).expect("sub device");
    assert_eq!(state.live_user_frames(), 0);
    let dev_leaf = state.raw_leaf(reloc.start.raw()).expect("dev leaf");
    assert_eq!(
        (dev_leaf & ATTR_INDEX_MASK) >> PAGE_ATTR_INDEX_SHIFT,
        PAGE_ATTR_DEVICE_INDEX
    );
    assert_ne!(dev_leaf & PXN, 0);
    space.protect(reloc, RO).expect("protect device RO");
    let dev_ro = state.raw_leaf(reloc.start.raw()).expect("dev ro");
    assert_eq!(
        (dev_ro & ATTR_INDEX_MASK) >> PAGE_ATTR_INDEX_SHIFT,
        PAGE_ATTR_DEVICE_INDEX,
        "protect must preserve device MAIR index"
    );
    assert_eq!(dev_ro & AP_MASK, AP_KERNEL_RO);

    space.restore(reloc).expect("restore");
    assert_eq!(state.live_user_frames(), 1);

    let wc = DeviceRegion {
        physical: ext,
        attributes: DeviceRegionAttributes {
            kind: MemoryKind::WriteCombining,
            writable: false,
            prefetchable: true,
        },
    };
    space.substitute_device(reloc, wc).expect("sub wc");
    let wc_leaf = state.raw_leaf(reloc.start.raw()).expect("wc leaf");
    assert_eq!(
        (wc_leaf & ATTR_INDEX_MASK) >> PAGE_ATTR_INDEX_SHIFT,
        PAGE_ATTR_NORMAL_NC_INDEX
    );
    space.withdraw(reloc).expect("withdraw");
    space.release(reloc).expect("release reloc");
    state.free_external_range(ext);
    assert_eq!(state.live_user_frames(), 0);

    // 4. DMA run allocation & freeing.
    let run = space
        .allocate_run(
            2 * PAGE,
            DmaPlacement {
                align: PAGE as u64,
                limit: u64::MAX,
            },
        )
        .expect("allocate_run");
    space.free_run(run, PAGE as u64).expect("free_run");
    assert_eq!(state.live_user_frames(), 0);

    // 5. Tagged linear map (2 MiB block + 4 KiB edge) and device MMIO 2 MiB block walk.
    struct TestMemoryMap(Vec<BootMemoryRegion>);
    impl BootMemoryMap for TestMemoryMap {
        type Iter = std::vec::IntoIter<BootMemoryRegion>;
        fn regions(&self) -> Self::Iter {
            self.0.clone().into_iter()
        }
    }
    let mem_map = TestMemoryMap(vec![BootMemoryRegion {
        start: 0x001F_F000,
        end: 0x0040_1000,
        kind: BootMemoryKind::Usable,
    }]);
    let max_end = space.map_tagged_memory(&mem_map);
    assert_eq!(max_end, 0x0040_1000);
    let edge_leaf = state
        .raw_leaf(TAGGED_HHDM_BASE + 0x001F_F000)
        .expect("edge 4K leaf");
    assert_eq!(
        (edge_leaf & ATTR_INDEX_MASK) >> PAGE_ATTR_INDEX_SHIFT,
        PAGE_ATTR_NORMAL_TAGGED_INDEX
    );
    let block_l2 = state
        .raw_l2(TAGGED_HHDM_BASE + 0x0020_0000)
        .expect("2 MiB tagged block");
    assert_eq!(block_l2 & 0b11, BLOCK_DESCRIPTOR);
    assert_eq!(
        (block_l2 & ATTR_INDEX_MASK) >> PAGE_ATTR_INDEX_SHIFT,
        PAGE_ATTR_NORMAL_TAGGED_INDEX
    );

    let hhdm_offset = 0xFFFF_8000_0000_0000usize;
    let mmio_va = space.map_device_mmio(0x0900_0000, 4096, hhdm_offset);
    assert_eq!(mmio_va, hhdm_offset + 0x0900_0000);
    let mmio_l2 = state.raw_l2(mmio_va).expect("mmio L2");
    assert_eq!(mmio_l2 & 0b11, BLOCK_DESCRIPTOR);
    assert_eq!(
        (mmio_l2 & ATTR_INDEX_MASK) >> PAGE_ATTR_INDEX_SHIFT,
        PAGE_ATTR_DEVICE_INDEX
    );
}

#[test]
fn concurrent_lock_free_walks_and_demand_zero_races() {
    let state = HostState::new(true, false);
    let space = Arc::new(Aarch64UserAddressSpace::new(HostMachine(Arc::clone(
        &state,
    ))));

    let dz_range = space.reserve(8 * PAGE).expect("reserve dz");
    space
        .ensure_demand_zero_subranges(dz_range, RW)
        .expect("prepare dz");

    // 1. Multiple threads race `resolve_demand_zero_fault` on the same pages.
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let space = Arc::clone(&space);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for i in 0..8 {
                let va = VirtAddr::new(dz_range.start.raw() + i * PAGE);
                let resolved = space
                    .resolve_demand_zero_fault(va, true, false)
                    .expect("no OOM");
                assert!(resolved || space.is_page_present(va));
                let _ = space.classify_write_fault(va);
            }
        }));
    }
    for handle in handles {
        handle.join().expect("thread join");
    }
    // Exactly 8 frames must remain live: every losing racer freed its speculative frame.
    assert_eq!(state.live_user_frames(), 8);

    // 2. Concurrent locked mutators (protect, scan/clear AF, relocate, commit/decommit)
    //    racing lock-free trap readers/writers (set_access_flag, classify_write_fault,
    //    is_page_present, swapped_token).
    let churn_range = space.reserve(4 * PAGE).expect("reserve churn");
    let stop = Arc::new(AtomicBool::new(false));
    let race_barrier = Arc::new(Barrier::new(3));

    let reader_space = Arc::clone(&space);
    let reader_stop = Arc::clone(&stop);
    let reader_barrier = Arc::clone(&race_barrier);
    let reader = thread::spawn(move || {
        reader_barrier.wait();
        while !reader_stop.load(Ordering::Acquire) {
            for i in 0..8 {
                let va = VirtAddr::new(dz_range.start.raw() + i * PAGE);
                let _ = reader_space.set_access_flag(va);
                let _ = reader_space.classify_write_fault(va);
                let _ = reader_space.is_page_present(va);
                let _ = reader_space.swapped_token(va);
            }
            for i in 0..4 {
                let va = VirtAddr::new(churn_range.start.raw() + i * PAGE);
                let _ = reader_space.is_page_present(va);
                let _ = reader_space.resolve_demand_zero_fault(va, true, false);
            }
        }
    });

    let mutator_space = Arc::clone(&space);
    let mutator_barrier = Arc::clone(&race_barrier);
    let mutator = thread::spawn(move || {
        mutator_barrier.wait();
        for iter in 0..6 {
            let flags = if iter % 2 == 0 { RO } else { RW };
            mutator_space.protect(dz_range, flags).expect("protect");
            let _ = mutator_space.scan_committed_pages(7, |_, _, _| true);
        }
    });

    race_barrier.wait();
    for _ in 0..4 {
        space
            .ensure_demand_zero_subranges(churn_range, RW)
            .expect("churn dz");
        space
            .decommit_committed_subranges(churn_range)
            .expect("churn decommit");
    }
    mutator.join().expect("mutator join");
    stop.store(true, Ordering::Release);
    reader.join().expect("reader join");

    space.release(churn_range).expect("release churn");
    space.release(dz_range).expect("release dz");
    assert_eq!(state.live_user_frames(), 0);
}
