//! Host and Miri verification suite for [`RiscvUserAddressSpace`].
//!
//! Exercises Sv48 mapping, permission narrowing/widening (`R`/`W`/`X`, W-implies-R,
//! `TAGGED` rejection), `entry_phys` 44-bit PPN masking, unmapping, demand-zero
//! and demand-commit (including releasing untouched demand-commit regions), swap
//! PTE encode/decode and lifecycle, spurious A/D fault resolution, copy-on-write,
//! relocation, device/memory substitution, and multi-threaded lock-free races
//! over a strict-provenance host [`Machine`] test double.

use std::alloc::{Layout, alloc, alloc_zeroed, dealloc};
use std::collections::BTreeMap;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use helios_hal::cpu::ProcessorId;
use helios_hal::device::{DeviceRegion, DeviceRegionAttributes, DmaPlacement, MemoryKind};
use helios_hal::iommu::PhysicalRange;
use helios_hal::vmm::{
    AddressSpace, AddressSpaceError, PageAge, PageFlags, SwapToken, Translation, VirtAddr,
    VirtRange,
};
use helios_kernel::{MemoryOwner, WriteFaultAction};
use helios_riscv_vmm::{
    FaultAccess, LEVELS, Machine, PAGE_SHIFT, PAGE_SIZE, PTE_ACCESSED, PTE_COW, PTE_DEMAND_ZERO,
    PTE_DIRTY, PTE_EXECUTE, PTE_LEAF_MASK, PTE_PPN_SHIFT, PTE_READ, PTE_SWAP, PTE_VALID, PTE_WRITE,
    PageTable, RiscvUserAddressSpace, USER_VA_BASE, USER_VA_END, demand_zero_entry, entry_phys,
    is_demand_zero_entry, level_index, swap_entry, swap_entry_token,
};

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

fn token(raw: u32) -> SwapToken {
    SwapToken::new(raw).expect("non-zero swap token")
}

struct OwnedTable {
    ptr: *mut PageTable,
}

// SAFETY: `PageTable` holds `AtomicU64` entries accessed only via synchronized
// or atomic operations; ownership moves with `HostState`.
unsafe impl Send for OwnedTable {}
// SAFETY: concurrent walks only use atomic operations on individual slots.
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
    local_page_fences: Mutex<Vec<usize>>,
    local_all_fences: AtomicUsize,
    remote_fences: Mutex<Vec<(usize, usize)>>,
    icache_fences: AtomicUsize,
    fail_frame_after: AtomicUsize,
    fail_table_after: AtomicUsize,
}

impl HostState {
    fn new() -> Arc<Self> {
        let root_phys = 0x0010_0000;
        let root_ptr = Box::into_raw(Box::new(PageTable::new()));
        let mut tables = BTreeMap::new();
        tables.insert(root_phys, OwnedTable { ptr: root_ptr });
        Arc::new(Self {
            root_phys,
            next_phys: AtomicUsize::new(root_phys + PAGE_SIZE),
            tables: Mutex::new(tables),
            frames: Mutex::new(BTreeMap::new()),
            addr_to_phys: Mutex::new(BTreeMap::new()),
            owner: AtomicU64::new(9),
            local_page_fences: Mutex::new(Vec::new()),
            local_all_fences: AtomicUsize::new(0),
            remote_fences: Mutex::new(Vec::new()),
            icache_fences: AtomicUsize::new(0),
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
            // SAFETY: `layout` has non-zero page-aligned size.
            unsafe { alloc_zeroed(layout) }
        } else {
            // SAFETY: `layout` has non-zero page-aligned size.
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
        let bytes = pages * PAGE_SIZE;
        let layout = Layout::from_size_align(bytes, PAGE_SIZE).expect("external layout");
        let (phys, _) = self.alloc_backing(layout, true, true);
        PhysicalRange::new(phys as u64, bytes as u64)
    }

    fn free_external_range(&self, range: PhysicalRange) {
        let phys = range.start as usize;
        let rec = self
            .frames
            .lock()
            .expect("frames map")
            .remove(&phys)
            .expect("external range must still be live");
        assert!(rec.external, "expected external range");
        self.addr_to_phys
            .lock()
            .expect("addr map")
            .remove(&rec.ptr.addr().get());
        // SAFETY: `rec.ptr` was allocated with `rec.layout`.
        unsafe { dealloc(rec.ptr.as_ptr(), rec.layout) };
    }

    fn live_user_frames(&self) -> usize {
        self.frames
            .lock()
            .expect("frames map")
            .values()
            .filter(|rec| !rec.external)
            .count()
    }

    fn take_remote_fences(&self) -> Vec<(usize, usize)> {
        core::mem::take(&mut *self.remote_fences.lock().expect("remote_fences"))
    }

    fn take_local_page_fences(&self) -> Vec<usize> {
        core::mem::take(&mut *self.local_page_fences.lock().expect("local_page_fences"))
    }

    fn local_all_fence_count(&self) -> usize {
        self.local_all_fences.load(Ordering::Acquire)
    }

    fn icache_fence_count(&self) -> usize {
        self.icache_fences.load(Ordering::Acquire)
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
        for level in (1..LEVELS).rev() {
            let idx = level_index(virt, level);
            // SAFETY: `table` is a live `PageTable` owned by `self` and `idx < 512`.
            let slot = unsafe { PageTable::slot_ptr(table, idx) };
            // SAFETY: `slot` is an aligned `AtomicU64` PTE in a live table.
            let entry = unsafe { &*slot }.load(Ordering::Acquire);
            if entry & PTE_VALID == 0 || entry & PTE_LEAF_MASK != 0 {
                return None;
            }
            table = self.table_ptr(entry_phys(entry));
        }
        let leaf_idx = level_index(virt, 0);
        // SAFETY: `table` is a live L0 `PageTable` and `leaf_idx < 512`.
        let slot = unsafe { PageTable::slot_ptr(table, leaf_idx) };
        // SAFETY: `slot` is an aligned `AtomicU64` PTE in a live table.
        Some(unsafe { &*slot }.load(Ordering::Acquire))
    }

    fn clear_leaf_bits(&self, virt: usize, mask: u64) {
        let mut table = self.table_ptr(self.root_phys);
        for level in (1..LEVELS).rev() {
            let idx = level_index(virt, level);
            // SAFETY: `table` is a live `PageTable` and `idx < 512`.
            let slot = unsafe { PageTable::slot_ptr(table, idx) };
            // SAFETY: `slot` is an aligned `AtomicU64` PTE.
            let entry = unsafe { &*slot }.load(Ordering::Acquire);
            assert_ne!(entry & PTE_VALID, 0);
            table = self.table_ptr(entry_phys(entry));
        }
        let leaf_idx = level_index(virt, 0);
        // SAFETY: `table` is a live L0 `PageTable` and `leaf_idx < 512`.
        let slot = unsafe { PageTable::slot_ptr(table, leaf_idx) };
        // SAFETY: `slot` is an aligned `AtomicU64` PTE.
        unsafe { &*slot }.fetch_and(!mask, Ordering::AcqRel);
    }

    fn frame_ptr_for(&self, phys: usize) -> *mut u8 {
        let frames = self.frames.lock().expect("frames map");
        if let Some(rec) = frames.get(&phys) {
            return rec.ptr.as_ptr();
        }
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
        assert!(offset < PAGE_SIZE);
        let ptr = self.frame_ptr_for(phys);
        // SAFETY: `phys` is a live `PAGE_SIZE`-byte frame and `offset < PAGE_SIZE`.
        let slot = unsafe { ptr.add(offset) };
        // SAFETY: `slot` points to a writable byte inside the live frame.
        unsafe { slot.write(value) };
    }

    fn read_frame_byte(&self, phys: usize, offset: usize) -> u8 {
        assert!(offset < PAGE_SIZE);
        let ptr = self.frame_ptr_for(phys);
        // SAFETY: `phys` is a live `PAGE_SIZE`-byte frame and `offset < PAGE_SIZE`.
        let slot = unsafe { ptr.add(offset) };
        // SAFETY: `slot` points to an initialized byte inside the live frame.
        unsafe { slot.read() }
    }
}

impl Drop for HostState {
    fn drop(&mut self) {
        for (_, table) in core::mem::take(self.tables.get_mut().expect("tables")) {
            // SAFETY: every table came from `Box::into_raw(Box::new(PageTable::new()))`.
            unsafe { drop(Box::from_raw(table.ptr)) };
        }
        for (_, rec) in core::mem::take(self.frames.get_mut().expect("frames")) {
            // SAFETY: every frame came from `alloc` / `alloc_zeroed` with `rec.layout`.
            unsafe { dealloc(rec.ptr.as_ptr(), rec.layout) };
        }
    }
}

#[derive(Clone)]
struct HostMachine(Arc<HostState>);

// SAFETY: `HostState` preserves full pointer provenance for every table and
// frame allocation, keeps all table frames alive until `HostState` drops, and
// implements `physical_address` as the exact inverse of `frame_pointer`.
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
        let phys = self.0.alloc_phys(PAGE_SIZE, PAGE_SIZE);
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
        let layout = Layout::from_size_align(PAGE_SIZE, PAGE_SIZE).expect("page layout");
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
        assert_eq!(rec.layout.size(), PAGE_SIZE);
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

    fn fence_local_page(&self, virt: usize) {
        self.0
            .local_page_fences
            .lock()
            .expect("local_page_fences")
            .push(virt);
    }

    fn fence_local_all(&self) {
        self.0.local_all_fences.fetch_add(1, Ordering::AcqRel);
    }

    fn remote_sfence_vma(&self, start: usize, byte_len: usize) {
        self.0
            .remote_fences
            .lock()
            .expect("remote_fences")
            .push((start, byte_len));
    }

    fn fence_instruction_streams(&self) {
        self.0.icache_fences.fetch_add(1, Ordering::AcqRel);
    }
}

#[test]
fn commit_permissions_sv48_bits_and_release() {
    let state = HostState::new();
    let space = RiscvUserAddressSpace::new(HostMachine(Arc::clone(&state)));

    let range = space.reserve(4 * PAGE_SIZE).expect("reserve");
    assert!(range.start.raw() >= USER_VA_BASE && range.end().raw() <= USER_VA_END);
    assert_eq!(space.translate(range.start), Translation::Reserved);

    // Empty flags and TAGGED are rejected on RISC-V.
    assert_eq!(
        space.commit(VirtRange::new(range.start, PAGE_SIZE), PageFlags::empty()),
        Err(AddressSpaceError::InvalidFlags)
    );
    assert_eq!(
        space.commit(
            VirtRange::new(range.start, PAGE_SIZE),
            PageFlags::READ | PageFlags::TAGGED
        ),
        Err(AddressSpaceError::InvalidFlags)
    );

    let p0 = VirtRange::new(range.start, PAGE_SIZE);
    let p1 = VirtRange::new(VirtAddr::new(range.start.raw() + PAGE_SIZE), PAGE_SIZE);
    let p2 = VirtRange::new(VirtAddr::new(range.start.raw() + 2 * PAGE_SIZE), PAGE_SIZE);
    let p3 = VirtRange::new(VirtAddr::new(range.start.raw() + 3 * PAGE_SIZE), PAGE_SIZE);

    space.commit(p0, RO).expect("commit RO");
    // Write-only flag implies read so Sv48 never produces reserved W=1,R=0 encoding.
    space
        .commit(p1, PageFlags::WRITE)
        .expect("commit WRITE implies READ");
    space.commit(p2, RX).expect("commit RX");
    space.commit(p3, RWX).expect("commit RWX");

    let e0 = state.raw_leaf(p0.start.raw()).expect("e0");
    assert_eq!(
        e0 & (PTE_VALID | PTE_LEAF_MASK | PTE_ACCESSED | PTE_DIRTY),
        PTE_VALID | PTE_READ | PTE_ACCESSED | PTE_DIRTY
    );

    let e1 = state.raw_leaf(p1.start.raw()).expect("e1");
    assert_eq!(e1 & PTE_LEAF_MASK, PTE_READ | PTE_WRITE);

    let e2 = state.raw_leaf(p2.start.raw()).expect("e2");
    assert_eq!(e2 & PTE_LEAF_MASK, PTE_READ | PTE_EXECUTE);

    let e3 = state.raw_leaf(p3.start.raw()).expect("e3");
    assert_eq!(e3 & PTE_LEAF_MASK, PTE_READ | PTE_WRITE | PTE_EXECUTE);

    assert!(space.is_page_present(p3.start));
    assert_eq!(space.owned_resident_bytes(9), (4 * PAGE_SIZE) as u64);

    // `entry_phys` masks bits [63:54] so upper reserved/software bits never leak into PA.
    let synthetic = ((0x0042_0000u64 >> PAGE_SHIFT) << PTE_PPN_SHIFT) | PTE_DEMAND_ZERO | (1 << 62);
    assert_eq!(entry_phys(synthetic), 0x0042_0000);

    space.release(range).expect("release");
    assert_eq!(state.live_user_frames(), 0);
    assert_eq!(space.translate(range.start), Translation::Unmapped);
}

#[test]
fn protect_narrowing_widening_and_spurious_fault_resolution() {
    let state = HostState::new();
    let space = RiscvUserAddressSpace::new(HostMachine(Arc::clone(&state)));

    let range = space.reserve(2 * PAGE_SIZE).expect("reserve");
    space.commit(range, RWX).expect("commit RWX");
    let _ = state.take_remote_fences();

    // Narrow RWX -> RW -> RO -> widen to RX -> narrow to RO.
    space.protect(range, RW).expect("protect RW");
    assert_eq!(
        state.take_remote_fences(),
        vec![(range.start.raw(), 2 * PAGE_SIZE)]
    );
    assert_eq!(
        state.raw_leaf(range.start.raw()).expect("leaf") & PTE_LEAF_MASK,
        PTE_READ | PTE_WRITE
    );

    space.protect(range, RO).expect("protect RO");
    assert_eq!(
        state.raw_leaf(range.start.raw()).expect("leaf") & PTE_LEAF_MASK,
        PTE_READ
    );

    space.protect(range, RX).expect("protect RX");
    assert_eq!(
        state.raw_leaf(range.start.raw()).expect("leaf") & PTE_LEAF_MASK,
        PTE_READ | PTE_EXECUTE
    );

    // Clear A and D bits (simulating aging / Svade) and verify `resolve_spurious_fault`.
    space.protect(range, RW).expect("protect RW");
    state.clear_leaf_bits(range.start.raw(), PTE_ACCESSED | PTE_DIRTY);
    let fences_before = state.local_all_fence_count();

    // Fetch on RW page is NOT spurious (missing X).
    assert!(!space.resolve_spurious_fault(range.start, FaultAccess::Fetch));

    // Load sets A only and issues local full sfence.vma.
    assert!(space.resolve_spurious_fault(range.start, FaultAccess::Load));
    assert_eq!(state.local_all_fence_count(), fences_before + 1);
    let after_load = state.raw_leaf(range.start.raw()).expect("leaf");
    assert_ne!(after_load & PTE_ACCESSED, 0);
    assert_eq!(after_load & PTE_DIRTY, 0);

    // Store sets both A and D.
    assert!(space.resolve_spurious_fault(range.start, FaultAccess::Store));
    let after_store = state.raw_leaf(range.start.raw()).expect("leaf");
    assert_ne!(after_store & PTE_ACCESSED, 0);
    assert_ne!(after_store & PTE_DIRTY, 0);

    space.release(range).expect("release");
    assert_eq!(state.live_user_frames(), 0);
}

#[test]
fn partial_commit_and_table_exhaustion_rollback_cleanly() {
    let state = HostState::new();
    let space = RiscvUserAddressSpace::new(HostMachine(Arc::clone(&state)));

    let range = space.reserve(4 * PAGE_SIZE).expect("reserve");
    state.fail_frame_after.store(2, Ordering::Release);
    assert_eq!(space.commit(range, RW), Err(AddressSpaceError::OutOfFrames));
    assert_eq!(state.live_user_frames(), 0);
    state.fail_frame_after.store(usize::MAX, Ordering::Release);

    let big = space.reserve(4 * 1024 * 1024).expect("reserve big");
    let boundary = (big.start.raw() + 2 * 1024 * 1024) & !(2 * 1024 * 1024 - 1);
    let straddle = VirtRange::new(VirtAddr::new(boundary - PAGE_SIZE), 2 * PAGE_SIZE);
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
fn demand_zero_and_demand_commit_including_release_with_untouched_pages() {
    let state = HostState::new();
    let space = RiscvUserAddressSpace::new(HostMachine(Arc::clone(&state)));

    let range = space.reserve(3 * PAGE_SIZE).expect("reserve");
    space
        .ensure_demand_zero_subranges(range, RX)
        .expect("demand-zero RX");
    assert_eq!(state.live_user_frames(), 0);
    assert_eq!(space.owned_resident_bytes(9), 0);

    let p0 = range.start;
    let p1 = VirtAddr::new(range.start.raw() + PAGE_SIZE);
    assert!(is_demand_zero_entry(state.raw_leaf(p0.raw()).expect("dz")));

    // Store on RX demand-zero page is rejected; Fetch materializes and fences icache.
    assert_eq!(
        space.resolve_demand_zero_fault(p0, FaultAccess::Store),
        Ok(false)
    );
    let icache_before = state.icache_fence_count();
    assert_eq!(
        space.resolve_demand_zero_fault(p0, FaultAccess::Fetch),
        Ok(true)
    );
    assert_eq!(state.icache_fence_count(), icache_before + 1);
    assert_eq!(state.live_user_frames(), 1);

    // Protect untouched demand-zero p1 from RX -> RW without remote shootdown.
    let _ = state.take_remote_fences();
    space
        .protect(VirtRange::new(p1, PAGE_SIZE), RW)
        .expect("protect dz");
    assert!(state.take_remote_fences().is_empty());
    assert_eq!(
        space.resolve_demand_zero_fault(p1, FaultAccess::Store),
        Ok(true)
    );
    assert_eq!(state.live_user_frames(), 2);

    space.decommit_committed_subranges(range).expect("decommit");
    assert_eq!(state.live_user_frames(), 0);

    // Regression test: releasing a reservation containing a prepared demand-commit
    // region where some pages were never faulted must succeed cleanly without
    // stranding the reservation or leaking the faulted frame.
    space
        .prepare_demand_commit(range, RW)
        .expect("prepare_demand_commit");
    let phys = space.machine().allocate_frame().expect("alloc frame");
    let frame_ptr = NonNull::new(space.machine().frame_pointer(phys)).expect("non-null");
    assert_eq!(
        space.commit_demand_page(VirtAddr::new(USER_VA_BASE - PAGE_SIZE), frame_ptr, RW),
        Err(AddressSpaceError::NotDemandCommit)
    );
    space
        .commit_demand_page(p1, frame_ptr, RW)
        .expect("commit_demand_page");
    space
        .release(range)
        .expect("release with untouched demand-commit leaves must succeed");
    assert_eq!(state.live_user_frames(), 0);
    assert_eq!(space.translate(range.start), Translation::Unmapped);
}

#[test]
fn swap_pte_encoding_aging_detach_and_put_back() {
    assert_eq!(swap_entry_token(0), None);
    assert_eq!(swap_entry_token(PTE_SWAP), None);
    assert_eq!(swap_entry_token(swap_entry(token(1)) | PTE_VALID), None);
    assert_eq!(
        swap_entry_token(demand_zero_entry(PTE_READ | PTE_WRITE)),
        None
    );
    assert_eq!(
        swap_entry_token(PTE_SWAP | (1u64 << (PTE_PPN_SHIFT + 32))),
        None
    );
    for raw in [1u32, 77, 0x1234_5678, u32::MAX] {
        let tok = token(raw);
        let pte = swap_entry(tok);
        assert_eq!(pte & PTE_VALID, 0);
        assert_eq!(pte & PTE_SWAP, PTE_SWAP);
        assert_eq!(swap_entry_token(pte), Some(tok));
        assert!(!is_demand_zero_entry(pte));
    }

    let state = HostState::new();
    let space = RiscvUserAddressSpace::new(HostMachine(Arc::clone(&state)));

    let range = space.reserve(2 * PAGE_SIZE).expect("reserve");
    space.commit(range, RW).expect("commit");
    let p0 = range.start;
    let p1 = VirtAddr::new(range.start.raw() + PAGE_SIZE);

    let phys0 = match space.translate(p0) {
        Translation::Committed { frame, .. } => frame.phys_addr(),
        other => panic!("unexpected {other:?}"),
    };
    state.write_frame_byte(phys0, 31, 0x5C);

    // Aging pass clears A and calls local full fence.
    let fences_before = state.local_all_fence_count();
    let mut ages = Vec::new();
    space.scan_committed_pages(9, |addr, _, age| {
        ages.push((addr, age));
        true
    });
    assert_eq!(ages, vec![(p0, PageAge::Hot), (p1, PageAge::Hot)]);
    assert_eq!(state.local_all_fence_count(), fences_before + 1);

    // Faulting load on p0 restores A; p1 remains Cold.
    assert!(space.resolve_spurious_fault(p0, FaultAccess::Load));
    ages.clear();
    space.scan_committed_pages(9, |addr, _, age| {
        ages.push((addr, age));
        true
    });
    assert_eq!(ages, vec![(p0, PageAge::Hot), (p1, PageAge::Cold)]);

    // Detach both pages -> single contiguous remote_sfence_vma shootdown.
    let _ = state.take_remote_fences();
    let mut detached = Vec::new();
    space.detach_pages(&[(p0, token(20)), (p1, token(21))], &mut detached);
    assert_eq!(state.take_remote_fences(), vec![(p0.raw(), 2 * PAGE_SIZE)]);
    let page0 = detached.remove(0).expect("detach p0");
    let page1 = detached.remove(0).expect("detach p1");
    assert_eq!(space.swapped_token(p0), Some(token(20)));
    assert_eq!(space.swapped_token(p1), Some(token(21)));
    assert_eq!(page0.bytes()[31], 0x5C);

    // Protect p0 to RX while swapped, then put back: fences instruction streams & local page.
    space
        .protect(VirtRange::new(p0, PAGE_SIZE), RX)
        .expect("protect swapped");
    let icache_before = state.icache_fence_count();
    let _ = state.take_local_page_fences();
    space.put_back_page(page0).expect("put_back p0");
    assert_eq!(state.icache_fence_count(), icache_before + 1);
    assert_eq!(state.take_local_page_fences(), vec![p0.raw()]);
    assert_eq!(
        state.raw_leaf(p0.raw()).expect("restored") & PTE_LEAF_MASK,
        PTE_READ | PTE_EXECUTE
    );

    // Decommit swapped p1 -> clears swap leaf and queues orphan token 21.
    space
        .decommit(VirtRange::new(p1, PAGE_SIZE))
        .expect("decommit swapped p1");
    let mut orphans = Vec::new();
    space.drain_orphaned_swap_tokens(|t| orphans.push(t));
    assert_eq!(orphans, vec![token(21)]);
    let p1_phys = space
        .machine()
        .physical_address(page1.into_frame())
        .expect("p1 phys");
    space.machine().free_frame(p1_phys);

    space.release(range).expect("release");
    assert_eq!(state.live_user_frames(), 0);
}

#[test]
fn cow_relocation_substitution_and_runs() {
    let state = HostState::new();
    let space = RiscvUserAddressSpace::new(HostMachine(Arc::clone(&state)));

    let mut image_bytes = vec![0u8; 2 * PAGE_SIZE];
    image_bytes[0] = 0x33;
    image_bytes[PAGE_SIZE + 9] = 0x44;
    let image = space.create_cow_image(&image_bytes).expect("cow image");
    assert_eq!(state.live_user_frames(), 2);

    let r1 = space.reserve(2 * PAGE_SIZE).expect("r1");
    let r2 = space.reserve(2 * PAGE_SIZE).expect("r2");
    space.map_cow_image(r1, image, RW).expect("map r1");
    space.map_cow_image(r2, image, RW).expect("map r2");
    assert_eq!(
        space.classify_write_fault(r1.start),
        WriteFaultAction::CopyOnWrite
    );
    let cow_leaf = state.raw_leaf(r1.start.raw()).expect("cow leaf");
    assert_ne!(cow_leaf & PTE_COW, 0);
    assert_eq!(cow_leaf & PTE_WRITE, 0);

    // Protect CoW mapping to RWX keeps PTE_WRITE clear and PTE_COW set.
    space.protect(r1, RWX).expect("protect CoW RWX");
    let cow_rwx = state.raw_leaf(r1.start.raw()).expect("cow rwx");
    assert_ne!(cow_rwx & PTE_COW, 0);
    assert_eq!(cow_rwx & PTE_WRITE, 0);
    assert_ne!(cow_rwx & PTE_EXECUTE, 0);

    // Resolve CoW fault on r1 page 0: copies frame, fences icache (RXW), clears PTE_COW.
    let icache_before = state.icache_fence_count();
    assert_eq!(space.resolve_cow_fault(r1.start), Ok(true));
    assert_eq!(state.icache_fence_count(), icache_before + 1);
    assert_eq!(state.live_user_frames(), 3);
    let broken = state.raw_leaf(r1.start.raw()).expect("broken");
    assert_eq!(broken & PTE_COW, 0);
    assert_ne!(broken & PTE_WRITE, 0);
    let priv_phys = entry_phys(broken);
    assert_eq!(state.read_frame_byte(priv_phys, 0), 0x33);

    space.release_cow_image(image).expect("release image");
    space.release(r1).expect("release r1");
    space.release(r2).expect("release r2");
    assert_eq!(state.live_user_frames(), 0);

    // Relocation copies data and frees old frame.
    let reloc = space.reserve(PAGE_SIZE).expect("reloc");
    space.commit(reloc, RW).expect("commit reloc");
    let old_phys = match space.translate(reloc.start) {
        Translation::Committed { frame, .. } => frame.phys_addr(),
        other => panic!("unexpected {other:?}"),
    };
    state.write_frame_byte(old_phys, 42, 0xBE);
    space.relocate(reloc).expect("relocate");
    let new_phys = match space.translate(reloc.start) {
        Translation::Committed { frame, .. } => frame.phys_addr(),
        other => panic!("unexpected {other:?}"),
    };
    assert_ne!(old_phys, new_phys);
    assert_eq!(state.read_frame_byte(new_phys, 42), 0xBE);

    // Device substitution, restore, and withdraw never free external frames.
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
    assert_eq!(
        state.raw_leaf(reloc.start.raw()).expect("dev leaf") & PTE_LEAF_MASK,
        PTE_READ | PTE_WRITE
    );
    space.restore(reloc).expect("restore");
    assert_eq!(state.live_user_frames(), 1);
    space
        .substitute_memory(reloc, ext, RO)
        .expect("sub memory RO");
    assert_eq!(state.live_user_frames(), 0);
    space.withdraw(reloc).expect("withdraw");
    space.release(reloc).expect("release reloc");
    state.free_external_range(ext);

    let run = space
        .allocate_run(
            2 * PAGE_SIZE,
            DmaPlacement {
                align: PAGE_SIZE as u64,
                limit: u64::MAX,
            },
        )
        .expect("allocate_run");
    space.free_run(run, PAGE_SIZE as u64).expect("free_run");
    assert_eq!(state.live_user_frames(), 0);
}

#[test]
fn concurrent_lock_free_walks_and_demand_zero_races() {
    let state = HostState::new();
    let space = Arc::new(RiscvUserAddressSpace::new(HostMachine(Arc::clone(&state))));

    let dz_range = space.reserve(8 * PAGE_SIZE).expect("reserve dz");
    space
        .ensure_demand_zero_subranges(dz_range, RW)
        .expect("prepare dz");

    // 1. Multiple threads race `resolve_demand_zero_fault` on the same 8 pages.
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let space = Arc::clone(&space);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for i in 0..8 {
                let va = VirtAddr::new(dz_range.start.raw() + i * PAGE_SIZE);
                let resolved = space
                    .resolve_demand_zero_fault(va, FaultAccess::Store)
                    .expect("no OOM");
                assert!(resolved || space.is_page_present(va));
                let _ = space.classify_write_fault(va);
            }
        }));
    }
    for handle in handles {
        handle.join().expect("thread join");
    }
    assert_eq!(state.live_user_frames(), 8);

    // 2. Concurrent mutators (protect, scan/clear A, demand-zero churn) racing
    //    lock-free trap handlers (`resolve_spurious_fault`, `classify_write_fault`,
    //    `is_page_present`, `swapped_token`, `resolve_demand_zero_fault`).
    let churn_range = space.reserve(4 * PAGE_SIZE).expect("reserve churn");
    let stop = Arc::new(AtomicBool::new(false));
    let race_barrier = Arc::new(Barrier::new(3));

    let reader_space = Arc::clone(&space);
    let reader_stop = Arc::clone(&stop);
    let reader_barrier = Arc::clone(&race_barrier);
    let reader = thread::spawn(move || {
        reader_barrier.wait();
        while !reader_stop.load(Ordering::Acquire) {
            for i in 0..8 {
                let va = VirtAddr::new(dz_range.start.raw() + i * PAGE_SIZE);
                let _ = reader_space.resolve_spurious_fault(va, FaultAccess::Load);
                let _ = reader_space.classify_write_fault(va);
                let _ = reader_space.is_page_present(va);
                let _ = reader_space.swapped_token(va);
            }
            for i in 0..4 {
                let va = VirtAddr::new(churn_range.start.raw() + i * PAGE_SIZE);
                let _ = reader_space.is_page_present(va);
                let _ = reader_space.resolve_demand_zero_fault(va, FaultAccess::Store);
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
            let _ = mutator_space.scan_committed_pages(9, |_, _, _| true);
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
