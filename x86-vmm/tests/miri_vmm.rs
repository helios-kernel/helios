//! Strict-provenance, leak-checked Miri test suite for `helios-x86-vmm`.
//!
//! Exercises page-table mapping, protection narrowing and rollback, unmapping,
//! substitution and physical-address bounds, L1TF-safe swap PTE encoding and
//! aging, CoW and demand-zero lifecycles, EPT bounds and concurrent readers,
//! and concurrent lock-free page-table readers/writers under both Stacked
//! Borrows and Tree Borrows (`-Zmiri-strict-provenance -Zmiri-preemption-rate=0.1`).

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::collections::BTreeMap;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use helios_hal::device::{DeviceRegion, DeviceRegionAttributes, DmaPlacement};
use helios_hal::hv::{GuestAddress, GuestRange, HvError};
use helios_hal::iommu::PhysicalRange;
use helios_hal::vmm::{
    AddressSpace, AddressSpaceError, PageAge, PageFlags, SwapToken, Translation, VirtAddr,
    VirtRange,
};
use helios_kernel::{MemoryOwner, WriteFaultAction};
use helios_x86_vmm::ept::{EPT_ENTRIES, EptMemory, EptTables};
use helios_x86_vmm::{Machine, USER_VA_BASE, USER_VA_END, X86UserAddressSpace, memory_type};
use x86_64::structures::paging::{Page, PageTableFlags, PhysFrame, Size4KiB};
use x86_64::{PhysAddr, VirtAddr as X86VirtAddr};

const PAGE: usize = 4096;
const ENTRY_ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;
const RETIRED_BIT: u64 = PageTableFlags::BIT_9.bits();
const SWAP_MARKER_BIT: u64 = PageTableFlags::BIT_10.bits();
const COW_BIT: u64 = PageTableFlags::BIT_11.bits();
const RO: PageFlags = PageFlags::READ;
const RW: PageFlags = PageFlags::READ.union(PageFlags::WRITE);
const RX: PageFlags = PageFlags::READ.union(PageFlags::EXECUTE);

struct Allocation {
    ptr: NonNull<u8>,
    layout: Layout,
}

// SAFETY: each `Allocation` owns an exclusive host allocation behind a `Mutex`
// until removed and deallocated once.
unsafe impl Send for Allocation {}

struct StrictHostMemory {
    root: PhysFrame,
    next_phys: AtomicUsize,
    tables: Mutex<BTreeMap<usize, NonNull<u8>>>,
    frames: Mutex<BTreeMap<usize, Allocation>>,
    ptr_to_phys: Mutex<BTreeMap<usize, (usize, usize)>>,
    owner: AtomicU64,
    fail_frame_alloc: AtomicBool,
    shootdowns: Mutex<Vec<(usize, usize)>>,
    local_invalidations: Mutex<Vec<(usize, usize)>>,
}

// SAFETY: all owned allocations are synchronized by `Mutex`es and only exposed
// while live.
unsafe impl Send for StrictHostMemory {}
// SAFETY: all fields use `Mutex`es or atomics.
unsafe impl Sync for StrictHostMemory {}

impl StrictHostMemory {
    fn new(owner: u64) -> Self {
        let next_phys = AtomicUsize::new(0x0010_0000);
        let layout = frame_layout();
        // SAFETY: `layout` has non-zero size 4096 and alignment 4096.
        let root_ptr =
            NonNull::new(unsafe { alloc_zeroed(layout) }).expect("root table allocation");
        let root_phys = next_phys.fetch_add(PAGE, Ordering::Relaxed);
        let mut tables = BTreeMap::new();
        tables.insert(root_phys, root_ptr);
        let mut ptr_to_phys = BTreeMap::new();
        ptr_to_phys.insert(root_ptr.addr().get(), (root_phys, PAGE));
        Self {
            root: PhysFrame::from_start_address(PhysAddr::new(root_phys as u64))
                .expect("4 KiB aligned root table"),
            next_phys,
            tables: Mutex::new(tables),
            frames: Mutex::new(BTreeMap::new()),
            ptr_to_phys: Mutex::new(ptr_to_phys),
            owner: AtomicU64::new(owner),
            fail_frame_alloc: AtomicBool::new(false),
            shootdowns: Mutex::new(Vec::new()),
            local_invalidations: Mutex::new(Vec::new()),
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

    fn live_frames(&self) -> usize {
        self.frames.lock().expect("frames lock").len()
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

    fn frame_pointer(&self, phys: usize) -> *mut u8 {
        if let Some(&ptr) = self.tables.lock().expect("tables lock").get(&phys) {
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
        // SAFETY: `offset < alloc.layout.size()`, staying within the same host
        // allocation with original provenance.
        unsafe { alloc.ptr.as_ptr().add(offset) }
    }

    fn physical_address(&self, pointer: NonNull<u8>) -> Option<usize> {
        let addr = pointer.addr().get();
        let map = self.ptr_to_phys.lock().expect("ptr_to_phys lock");
        let (&ptr_base, &(phys_base, size)) = map.range(..=addr).next_back()?;
        let offset = addr - ptr_base;
        (offset < size).then_some(phys_base + offset)
    }

    fn alloc_frame(&self) -> Result<usize, AddressSpaceError> {
        if self.fail_frame_alloc.load(Ordering::Acquire) {
            return Err(AddressSpaceError::OutOfFrames);
        }
        self.alloc_run(frame_layout())
    }

    fn alloc_run(&self, layout: Layout) -> Result<usize, AddressSpaceError> {
        // SAFETY: `layout` has non-zero size.
        let Some(ptr) = NonNull::new(unsafe { alloc_zeroed(layout) }) else {
            return Err(AddressSpaceError::OutOfFrames);
        };
        let phys = self.alloc_phys(layout);
        self.frames
            .lock()
            .expect("frames lock")
            .insert(phys, Allocation { ptr, layout });
        self.ptr_to_phys
            .lock()
            .expect("ptr_to_phys lock")
            .insert(ptr.addr().get(), (phys, layout.size()));
        Ok(phys)
    }

    fn free_frame(&self, phys: usize) {
        let alloc = self
            .frames
            .lock()
            .expect("frames lock")
            .remove(&phys)
            .unwrap_or_else(|| panic!("frame {phys:#x} was never allocated or already freed"));
        self.ptr_to_phys
            .lock()
            .expect("ptr_to_phys lock")
            .remove(&alloc.ptr.addr().get());
        // SAFETY: `alloc.ptr` came from `alloc_zeroed(alloc.layout)` and is
        // freed once.
        unsafe { dealloc(alloc.ptr.as_ptr(), alloc.layout) };
    }

    fn leaf_atomic(&self, virt: usize) -> Option<&AtomicU64> {
        let page = Page::<Size4KiB>::containing_address(X86VirtAddr::new(virt as u64));
        let mut table_phys = self.root.start_address().as_u64() as usize;
        for index in [page.p4_index(), page.p3_index(), page.p2_index()] {
            let table_ptr = self.frame_pointer(table_phys).cast::<[AtomicU64; 512]>();
            // SAFETY: `table_phys` is a live 4 KiB-aligned page table owned by
            // `self` until `self` drops.
            let table = unsafe { &*table_ptr };
            let raw = table[usize::from(index)].load(Ordering::Acquire);
            if raw & PageTableFlags::PRESENT.bits() == 0 {
                return None;
            }
            table_phys = (raw & ENTRY_ADDR_MASK) as usize;
        }
        let leaf_table_ptr = self.frame_pointer(table_phys).cast::<[AtomicU64; 512]>();
        // SAFETY: `table_phys` is a live 4 KiB-aligned L1 page table owned by
        // `self` for the lifetime of `&self`.
        let leaf_table = unsafe { &*leaf_table_ptr };
        Some(&leaf_table[usize::from(page.p1_index())])
    }

    fn raw_leaf(&self, virt: usize) -> Option<u64> {
        Some(self.leaf_atomic(virt)?.load(Ordering::Acquire))
    }

    fn or_leaf_bits(&self, virt: usize, bits: u64) {
        self.leaf_atomic(virt)
            .expect("leaf exists")
            .fetch_or(bits, Ordering::AcqRel);
    }

    fn write_frame_fill(&self, phys: usize, value: u8) {
        let ptr = self.frame_pointer(phys);
        // SAFETY: `phys` is a live exclusive 4 KiB frame owned by `self`.
        unsafe { core::ptr::write_bytes(ptr, value, PAGE) };
    }

    fn read_frame_bytes(&self, phys: usize) -> Vec<u8> {
        let ptr = self.frame_pointer(phys).cast_const();
        // SAFETY: `phys` is a live 4 KiB frame owned by `self`.
        unsafe { core::slice::from_raw_parts(ptr, PAGE) }.to_vec()
    }
}

impl Drop for StrictHostMemory {
    fn drop(&mut self) {
        let layout = frame_layout();
        for (_, ptr) in core::mem::take(self.tables.get_mut().expect("tables lock")) {
            // SAFETY: every table came from `alloc_zeroed(frame_layout())`.
            unsafe { dealloc(ptr.as_ptr(), layout) };
        }
        for (_, alloc) in core::mem::take(self.frames.get_mut().expect("frames lock")) {
            // SAFETY: every frame/run came from `alloc_zeroed(alloc.layout)`.
            unsafe { dealloc(alloc.ptr.as_ptr(), alloc.layout) };
        }
    }
}

fn frame_layout() -> Layout {
    Layout::from_size_align(PAGE, PAGE).expect("page layout")
}

struct StrictHost(Arc<StrictHostMemory>);

// SAFETY: every table, frame, and run is backed by a live 4 KiB-aligned host
// allocation; `frame_pointer` returns a pointer carrying the original
// allocation's provenance, `physical_address` inverts it, and tables stay live
// until `StrictHostMemory` drops.
unsafe impl Machine for StrictHost {
    fn root_table(&self) -> PhysFrame {
        self.0.root
    }

    fn allocate_table(&self) -> Option<PhysFrame> {
        let layout = frame_layout();
        // SAFETY: `layout` has non-zero size 4096 and alignment 4096.
        let ptr = NonNull::new(unsafe { alloc_zeroed(layout) })?;
        let phys = self.0.alloc_phys(layout);
        self.0.tables.lock().expect("tables lock").insert(phys, ptr);
        self.0
            .ptr_to_phys
            .lock()
            .expect("ptr_to_phys lock")
            .insert(ptr.addr().get(), (phys, PAGE));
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
        self.0.alloc_frame()
    }

    fn allocate_frame_beside(&self, _phys: usize) -> Result<usize, AddressSpaceError> {
        self.0.alloc_frame()
    }

    fn free_frame(&self, phys: usize) {
        self.0.free_frame(phys);
    }

    fn allocate_run(&self, layout: Layout) -> Result<usize, AddressSpaceError> {
        self.0.alloc_run(layout)
    }

    fn free_run(&self, phys: usize, _layout: Layout) {
        self.0.free_frame(phys);
    }

    fn current_owner(&self) -> MemoryOwner {
        MemoryOwner::new(self.0.owner.load(Ordering::Acquire))
    }

    fn invalidate_local(&self, range: VirtRange) {
        self.0
            .local_invalidations
            .lock()
            .expect("local invalidations lock")
            .push((range.start.raw(), range.byte_len));
    }

    fn shootdown(&self, range: VirtRange) {
        self.0
            .shootdowns
            .lock()
            .expect("shootdowns lock")
            .push((range.start.raw(), range.byte_len));
    }
}

fn fresh(owner: u64) -> (Arc<StrictHostMemory>, X86UserAddressSpace<StrictHost>) {
    let mem = Arc::new(StrictHostMemory::new(owner));
    let space = X86UserAddressSpace::new(StrictHost(Arc::clone(&mem)), 4);
    (mem, space)
}

fn token(raw: u32) -> SwapToken {
    SwapToken::new(raw).expect("non-zero swap token")
}

#[test]
fn page_table_map_protect_narrow_relocate_and_unmap() {
    let (mem, space) = fresh(1);
    let reservation = space.reserve(4 * PAGE).expect("reserve");
    let committed = VirtRange::new(reservation.start, 3 * PAGE);
    space.commit(committed, RW).expect("commit 3 pages");
    assert_eq!(mem.live_frames(), 3);
    assert!(mem.take_shootdowns().is_empty());

    let p0 = reservation.start;
    let p1 = VirtAddr::new(reservation.start.raw() + PAGE);
    let p2 = VirtAddr::new(reservation.start.raw() + 2 * PAGE);
    let frame0 = match space.translate(p0) {
        Translation::Committed { frame, flags } => {
            assert_eq!(flags, RW);
            assert_ne!(space.kernel_alias(frame).raw(), 0);
            frame.phys_addr()
        }
        other => panic!("expected committed p0, got {other:?}"),
    };
    mem.write_frame_fill(frame0, 0xAB);

    // Simulate hardware DIRTY bit and narrow permissions RW -> RO -> RX.
    mem.or_leaf_bits(p0.raw(), PageTableFlags::DIRTY.bits());
    space.protect(committed, RO).expect("protect RO");
    assert_eq!(mem.take_shootdowns(), [(committed.start.raw(), 3 * PAGE)]);
    assert_eq!(mem.take_local_invalidations().len(), 3);
    let raw_ro = mem.raw_leaf(p0.raw()).expect("p0 leaf");
    assert_eq!(raw_ro & PageTableFlags::WRITABLE.bits(), 0);
    assert_ne!(raw_ro & PageTableFlags::NO_EXECUTE.bits(), 0);
    assert_ne!(raw_ro & PageTableFlags::ACCESSED.bits(), 0);
    assert_ne!(raw_ro & PageTableFlags::DIRTY.bits(), 0);

    space.protect(committed, RX).expect("protect RX");
    let raw_rx = mem.raw_leaf(p0.raw()).expect("p0 leaf");
    assert_eq!(raw_rx & PageTableFlags::WRITABLE.bits(), 0);
    assert_eq!(raw_rx & PageTableFlags::NO_EXECUTE.bits(), 0);

    // Protecting across committed + uncommitted fails without mutating earlier leaves.
    assert_eq!(
        space.protect(reservation, RW),
        Err(AddressSpaceError::NotCommitted)
    );
    assert_eq!(
        mem.raw_leaf(p0.raw()).expect("p0 leaf") & PageTableFlags::WRITABLE.bits(),
        0
    );

    // Relocate copies frame contents to a new frame and frees the old frame.
    mem.take_shootdowns();
    space
        .relocate(VirtRange::new(p0, PAGE))
        .expect("relocate p0");
    assert_eq!(mem.take_shootdowns(), [(p0.raw(), PAGE)]);
    assert_eq!(mem.live_frames(), 3);
    let relocated_frame0 = match space.translate(p0) {
        Translation::Committed { frame, flags } => {
            assert_eq!(flags, RX);
            frame.phys_addr()
        }
        other => panic!("expected relocated p0, got {other:?}"),
    };
    assert_ne!(relocated_frame0, frame0);
    assert!(
        mem.read_frame_bytes(relocated_frame0)
            .iter()
            .all(|&b| b == 0xAB)
    );

    // Decommit middle page, then ensure_accessible_subranges over the whole span.
    space
        .decommit(VirtRange::new(p1, PAGE))
        .expect("decommit p1");
    assert_eq!(mem.live_frames(), 2);
    assert_eq!(space.translate(p1), Translation::Reserved);
    space
        .ensure_accessible_subranges(reservation, RW)
        .expect("ensure accessible");
    assert_eq!(mem.live_frames(), 4);
    assert!(space.is_page_present(p2));

    space.release(reservation).expect("release");
    assert_eq!(mem.live_frames(), 0);
}

#[test]
fn substitute_device_memory_restore_withdraw_and_bounds_checks() {
    let (mem, space) = fresh(2);
    let range = space.reserve(2 * PAGE).expect("reserve");
    space.commit(range, RW).expect("commit");
    assert_eq!(mem.live_frames(), 2);

    // Audit regression: reject >52-bit physical addresses and overflow instead of
    // silently truncating to `ENTRY_ADDR_MASK`.
    let high_phys = PhysicalRange::new(1u64 << 52, (2 * PAGE) as u64);
    assert_eq!(
        space.substitute_memory(range, high_phys, RW),
        Err(AddressSpaceError::Misaligned)
    );
    let wrapping_phys = PhysicalRange::new(u64::MAX - (PAGE as u64) + 1, (2 * PAGE) as u64);
    assert_eq!(
        space.substitute_memory(range, wrapping_phys, RW),
        Err(AddressSpaceError::Misaligned)
    );
    let high_device = DeviceRegion {
        physical: PhysicalRange::new(1u64 << 52, (2 * PAGE) as u64),
        attributes: DeviceRegionAttributes::REGISTERS,
    };
    assert_eq!(
        space.substitute_device(range, high_device),
        Err(AddressSpaceError::Misaligned)
    );

    // Audit regression: `commit_demand_page` rejects addresses outside the user
    // VA window (including non-canonical and kernel-half addresses) without
    // panicking or walking kernel tables.
    let probe_phys = mem.alloc_frame().expect("probe frame");
    let probe_ptr = NonNull::new(mem.frame_pointer(probe_phys)).expect("non-null frame");
    for bad_va in [
        0x1000usize,
        USER_VA_BASE - PAGE,
        USER_VA_END,
        0x0001_0000_0000_0000,
        0xffff_8000_0000_0000,
    ] {
        assert_eq!(
            space.commit_demand_page(VirtAddr::new(bad_va), probe_ptr, RW),
            Err(AddressSpaceError::NotDemandCommit)
        );
    }

    // Demand-commit happy path + double-commit Overlap rejection.
    let demand_range = space.reserve(PAGE).expect("reserve demand");
    space
        .prepare_demand_commit(demand_range, RW)
        .expect("prepare demand commit");
    space
        .commit_demand_page(demand_range.start, probe_ptr, RW)
        .expect("commit demand page");
    assert_eq!(
        space.commit_demand_page(demand_range.start, probe_ptr, RW),
        Err(AddressSpaceError::Overlap)
    );
    space
        .end_demand_commit(demand_range, demand_range)
        .expect("end demand commit");
    space.release(demand_range).expect("release demand");

    // Substitute a write-combining device region and verify PAT bits survive `protect`.
    let run = space
        .allocate_run(
            2 * PAGE,
            DmaPlacement {
                align: PAGE as u64,
                limit: u64::MAX,
            },
        )
        .expect("allocate run");
    let wc_region = DeviceRegion {
        physical: run,
        attributes: DeviceRegionAttributes::WRITE_COMBINING_MEMORY,
    };
    space
        .substitute_device(range, wc_region)
        .expect("substitute WC device");
    // Original 2 anonymous frames were freed; only the 1 run allocation remains.
    assert_eq!(mem.live_frames(), 1);
    let raw_wc = mem.raw_leaf(range.start.raw()).expect("wc leaf");
    assert_eq!(
        raw_wc & memory_type::MEMORY_TYPE_BITS.bits(),
        memory_type::device_leaf_flags(DeviceRegionAttributes::WRITE_COMBINING_MEMORY).bits()
            & memory_type::MEMORY_TYPE_BITS.bits()
    );
    space.protect(range, RO).expect("protect WC RO");
    let raw_wc_ro = mem
        .raw_leaf(range.start.raw())
        .expect("wc leaf after protect");
    assert_eq!(
        raw_wc_ro & memory_type::MEMORY_TYPE_BITS.bits(),
        raw_wc & memory_type::MEMORY_TYPE_BITS.bits(),
        "protect must preserve PAT/PCD/PWT memory type bits"
    );

    // Restore replaces substituted leaves with fresh frames without freeing the run.
    space.restore(range).expect("restore");
    assert_eq!(mem.live_frames(), 3);
    // Substitute again and withdraw.
    space
        .substitute_memory(range, run, RW)
        .expect("substitute memory");
    assert_eq!(mem.live_frames(), 1);
    space.withdraw(range).expect("withdraw");
    assert_eq!(mem.live_frames(), 1);
    space.free_run(run, PAGE as u64).expect("free run");
    space.release(range).expect("release");
    assert_eq!(mem.live_frames(), 0);
}

#[test]
fn l1tf_swap_leaf_encoding_put_back_aging_and_orphan_drain() {
    let (mem, space) = fresh(3);
    let tokens = [token(1), token(42), token(0x1234_5678), token(u32::MAX)];
    let range = space.reserve(tokens.len() * PAGE).expect("reserve");
    space.commit(range, RW).expect("commit");
    assert_eq!(mem.live_frames(), 4);

    // Write distinct patterns and verify hardware DIRTY bit survives aging scan.
    for idx in 0..tokens.len() {
        let addr = VirtAddr::new(range.start.raw() + idx * PAGE);
        let Translation::Committed { frame, .. } = space.translate(addr) else {
            panic!("expected committed page {idx}");
        };
        mem.write_frame_fill(frame.phys_addr(), 0x20 + idx as u8);
    }
    mem.or_leaf_bits(range.start.raw(), PageTableFlags::DIRTY.bits());

    mem.take_shootdowns();
    let mut ages = Vec::new();
    let visited = space.scan_committed_pages(3, |_addr, flags, age| {
        assert_eq!(flags, RW);
        ages.push(age);
        true
    });
    assert_eq!(visited, 4);
    assert!(ages.iter().all(|&a| a == PageAge::Hot));
    assert_eq!(mem.take_shootdowns(), [(range.start.raw(), 4 * PAGE)]);
    let raw0 = mem.raw_leaf(range.start.raw()).expect("page 0 leaf");
    assert_eq!(raw0 & PageTableFlags::ACCESSED.bits(), 0);
    assert_ne!(raw0 & PageTableFlags::DIRTY.bits(), 0);

    // Detach all 4 pages in one batch -> single shootdown and L1TF-safe swap PTEs.
    let requests: Vec<(VirtAddr, SwapToken)> = tokens
        .iter()
        .copied()
        .enumerate()
        .map(|(i, tok)| (VirtAddr::new(range.start.raw() + i * PAGE), tok))
        .collect();
    mem.take_shootdowns();
    let mut detached = Vec::new();
    space.detach_pages(&requests, &mut detached);
    assert_eq!(mem.take_shootdowns(), [(range.start.raw(), 4 * PAGE)]);

    let mut pages = Vec::new();
    for (idx, (outcome, tok)) in detached.into_iter().zip(tokens).enumerate() {
        let addr = VirtAddr::new(range.start.raw() + idx * PAGE);
        let page = outcome.expect("detach");
        assert_eq!(page.flags(), RW);
        assert!(page.bytes().iter().all(|&b| b == 0x20 + idx as u8));

        let raw = mem.raw_leaf(addr.raw()).expect("swap leaf");
        assert_eq!(raw & PageTableFlags::PRESENT.bits(), 0);
        assert_eq!(raw & RETIRED_BIT, 0);
        assert_eq!(raw & PageTableFlags::ACCESSED.bits(), 0);
        assert_eq!(raw & PageTableFlags::DIRTY.bits(), 0);
        assert_ne!(raw & SWAP_MARKER_BIT, 0);
        let pfn_field = raw & ENTRY_ADDR_MASK;
        assert_eq!(pfn_field, (!u64::from(tok.raw()) << 12) & ENTRY_ADDR_MASK);
        // Upper 8 bits of 40-bit PFN field stay 0xff (L1TF mitigation).
        assert_eq!(pfn_field & 0x000f_f000_0000_0000, 0x000f_f000_0000_0000);
        assert_eq!(space.swapped_token(addr), Some(tok));
        assert_eq!(
            space.swapped_token(VirtAddr::new(addr.raw() + 123)),
            Some(tok)
        );
        assert!(!space.is_page_present(addr));
        pages.push(page);
    }
    assert_eq!(
        space.swapped_token(VirtAddr::new(USER_VA_BASE - PAGE)),
        None
    );
    assert_eq!(space.swapped_token(VirtAddr::new(USER_VA_END)), None);

    // Protect swapped page 0 to RX and put it back with zero shootdown.
    let p0 = VirtRange::new(range.start, PAGE);
    mem.take_shootdowns();
    space.protect(p0, RX).expect("protect swapped page");
    assert!(mem.take_shootdowns().is_empty());
    let first = pages.remove(0);
    space.put_back_page(first).expect("put back p0");
    assert!(mem.take_shootdowns().is_empty());
    assert!(space.is_page_present(p0.start));
    assert_eq!(space.swapped_token(p0.start), None);
    let raw_p0 = mem.raw_leaf(p0.start.raw()).expect("restored p0 leaf");
    assert_eq!(raw_p0 & PageTableFlags::WRITABLE.bits(), 0);
    assert_eq!(raw_p0 & PageTableFlags::NO_EXECUTE.bits(), 0);

    // Manually release the remaining detached frames via our strict-provenance
    // machine (avoiding `UserMemoryPool`) and verify `release` drains orphans.
    for detached_page in pages {
        let frame_ptr = detached_page.into_frame();
        let phys = mem
            .physical_address(frame_ptr)
            .expect("detached frame belongs to StrictHostMemory");
        mem.free_frame(phys);
    }
    space.release(range).expect("release");
    let mut orphans = Vec::new();
    space.drain_orphaned_swap_tokens(|tok| orphans.push(tok));
    orphans.sort();
    assert_eq!(orphans, [token(42), token(0x1234_5678), token(u32::MAX)]);
    assert_eq!(mem.live_frames(), 0);
}

#[test]
fn cow_and_demand_zero_lifecycle_under_strict_provenance() {
    let (mem, space) = fresh(4);
    let mut image_bytes = vec![0u8; 2 * PAGE];
    image_bytes[0] = 0x11;
    image_bytes[PAGE] = 0x22;
    let image = space
        .create_cow_image(&image_bytes)
        .expect("create cow image");
    assert_eq!(mem.live_frames(), 2);

    let slot_a = space.reserve(4 * PAGE).expect("reserve slot A");
    let slot_b = space.reserve(4 * PAGE).expect("reserve slot B");
    // Demand-zero 4 pages, then overlay CoW onto first 2 pages.
    space
        .ensure_demand_zero_subranges(slot_a, RW)
        .expect("demand zero slot A");
    let cow_a = VirtRange::new(slot_a.start, 2 * PAGE);
    let cow_b = VirtRange::new(slot_b.start, 2 * PAGE);
    mem.take_shootdowns();
    space.map_cow_image(cow_a, image, RW).expect("map cow A");
    space.map_cow_image(cow_b, image, RW).expect("map cow B");
    assert!(mem.take_shootdowns().is_empty());
    assert_eq!(mem.live_frames(), 2);
    assert_eq!(space.owned_resident_bytes(4), 0);

    // Demand-zero fault enforces permissions and materializes zeroed frames.
    let dz_page = VirtAddr::new(slot_a.start.raw() + 2 * PAGE);
    assert_eq!(
        space.resolve_demand_zero_fault(dz_page, false, true),
        Ok(false)
    );
    assert_eq!(
        space.resolve_demand_zero_fault(dz_page, true, false),
        Ok(true)
    );
    assert_eq!(
        space.resolve_demand_zero_fault(dz_page, true, false),
        Ok(false)
    );
    assert_eq!(mem.live_frames(), 3);
    assert_eq!(space.owned_resident_bytes(4), PAGE as u64);

    // Protect CoW to RO then back to RW: hardware leaf stays RO + COW_BIT.
    space.protect(cow_a, RO).expect("protect cow RO");
    assert_eq!(space.resolve_cow_fault(cow_a.start), Ok(false));
    space.protect(cow_a, RW).expect("protect cow RW");
    let raw_cow = mem.raw_leaf(cow_a.start.raw()).expect("cow leaf");
    assert_ne!(raw_cow & COW_BIT, 0);
    assert_eq!(raw_cow & PageTableFlags::WRITABLE.bits(), 0);
    assert_eq!(
        space.classify_write_fault(cow_a.start),
        WriteFaultAction::CopyOnWrite
    );

    // OOM on CoW break leaves leaf intact.
    mem.fail_frame_alloc.store(true, Ordering::Release);
    assert_eq!(
        space.resolve_cow_fault(cow_a.start),
        Err(AddressSpaceError::OutOfFrames)
    );
    mem.fail_frame_alloc.store(false, Ordering::Release);

    // Successful CoW break copies shared frame and updates leaf to writable.
    assert_eq!(space.resolve_cow_fault(cow_a.start), Ok(true));
    assert_eq!(
        space.classify_write_fault(cow_a.start),
        WriteFaultAction::StaleTlb
    );
    assert_eq!(mem.live_frames(), 4);
    assert_eq!(space.owned_resident_bytes(4), 2 * PAGE as u64);

    // Release image handle before slots: frames stay live until last slot unmaps.
    space.release_cow_image(image).expect("release image");
    assert_eq!(mem.live_frames(), 4);
    space
        .decommit_committed_subranges(slot_a)
        .expect("decommit slot A");
    assert_eq!(mem.live_frames(), 2);
    space.release(slot_a).expect("release slot A");
    space.release(slot_b).expect("release slot B");
    assert_eq!(mem.live_frames(), 0);
}

#[test]
fn concurrent_page_table_readers_writers_and_demand_zero_races() {
    #[cfg(miri)]
    const ITERS: usize = 6;
    #[cfg(not(miri))]
    const ITERS: usize = 64;

    let (mem, space) = fresh(5);
    let space = Arc::new(space);
    let range = space.reserve(4 * PAGE).expect("reserve");

    // 1. Two threads race `resolve_demand_zero_fault` on the same pages across
    //    multiple rounds; every page must end up present and zero frames leak.
    for _ in 0..ITERS {
        space
            .ensure_demand_zero_subranges(range, RW)
            .expect("demand zero");
        let barrier = Barrier::new(2);
        thread::scope(|scope| {
            for _ in 0..2 {
                let space = Arc::clone(&space);
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    for i in 0..4 {
                        let va = VirtAddr::new(range.start.raw() + i * PAGE);
                        let _ = space.resolve_demand_zero_fault(va, true, false);
                    }
                });
            }
        });
        assert_eq!(mem.live_frames(), 4);
        for i in 0..4 {
            assert!(space.is_page_present(VirtAddr::new(range.start.raw() + i * PAGE)));
        }
        space
            .decommit_committed_subranges(range)
            .expect("decommit after race");
        assert_eq!(mem.live_frames(), 0);
    }

    // 2. Concurrent writer mutating mappings (demand-zero, protect, CoW,
    //    decommit) while a reader executes lock-free walks and fault helpers.
    let cow_img = space
        .create_cow_image(&vec![0x77u8; 2 * PAGE])
        .expect("create cow image");
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        let reader_space = Arc::clone(&space);
        let done_ref = &done;
        scope.spawn(move || {
            while !done_ref.load(Ordering::Acquire) {
                for i in 0..4 {
                    let va = VirtAddr::new(range.start.raw() + i * PAGE);
                    let _ = reader_space.is_page_present(va);
                    let _ = reader_space.classify_write_fault(va);
                    let _ = reader_space.swapped_token(va);
                    let _ = reader_space.resolve_demand_zero_fault(va, false, false);
                }
                thread::yield_now();
            }
        });

        let cow_sub = VirtRange::new(range.start, 2 * PAGE);
        for _ in 0..ITERS {
            space
                .ensure_demand_zero_subranges(range, RW)
                .expect("demand zero");
            space.protect(range, RO).expect("narrow RO");
            space.protect(range, RW).expect("widen RW");
            space.map_cow_image(cow_sub, cow_img, RW).expect("map cow");
            let _ = space.resolve_cow_fault(cow_sub.start);
            space.decommit_committed_subranges(range).expect("decommit");
        }
        done.store(true, Ordering::Release);
    });

    space.release(range).expect("release");
    space.release_cow_image(cow_img).expect("release cow");
    assert_eq!(mem.live_frames(), 0);
}

struct StrictEptMemory {
    live: AtomicUsize,
    next_phys: AtomicU64,
    tables: Mutex<BTreeMap<u64, NonNull<u8>>>,
}

// SAFETY: owned heap allocations live behind `Mutex<BTreeMap<..>>`.
unsafe impl Send for StrictEptMemory {}
// SAFETY: all interior state is synchronized by `Mutex` or atomics.
unsafe impl Sync for StrictEptMemory {}

impl StrictEptMemory {
    fn new() -> Self {
        Self {
            live: AtomicUsize::new(0),
            next_phys: AtomicU64::new(0x0010_0000),
            tables: Mutex::new(BTreeMap::new()),
        }
    }
}

// SAFETY: allocates 4 KiB-aligned zeroed frames with synthetic 52-bit physical
// addresses, preserves original allocation provenance in `table_ptr`, and frees
// each table once in `free_table`.
unsafe impl EptMemory for &StrictEptMemory {
    fn alloc_table(&self) -> Result<u64, HvError> {
        let layout = frame_layout();
        // SAFETY: `layout` has non-zero size 4096 and alignment 4096.
        let Some(ptr) = NonNull::new(unsafe { alloc_zeroed(layout) }) else {
            return Err(HvError::OutOfMemory);
        };
        let phys = self.next_phys.fetch_add(PAGE as u64, Ordering::Relaxed);
        self.tables
            .lock()
            .expect("ept tables lock")
            .insert(phys, ptr);
        self.live.fetch_add(1, Ordering::Relaxed);
        Ok(phys)
    }

    unsafe fn free_table(&self, phys: u64) {
        let ptr = self
            .tables
            .lock()
            .expect("ept tables lock")
            .remove(&phys)
            .expect("unknown EPT table");
        self.live.fetch_sub(1, Ordering::Relaxed);
        // SAFETY: `ptr` came from `alloc_zeroed(frame_layout())` and is freed once.
        unsafe { dealloc(ptr.as_ptr(), frame_layout()) };
    }

    fn table_ptr(&self, phys: u64) -> *mut [AtomicU64; EPT_ENTRIES] {
        let ptr = *self
            .tables
            .lock()
            .expect("ept tables lock")
            .get(&phys)
            .expect("unknown EPT table");
        ptr.as_ptr().cast::<[AtomicU64; EPT_ENTRIES]>()
    }
}

#[test]
fn ept_bounds_execute_only_and_concurrent_readers() {
    let mem = StrictEptMemory::new();
    {
        // `address_bits > 48` is clamped to 48 for 4-level EPT.
        let mut ept = EptTables::new(&mem, 52, true).expect("new EPT");
        let range = GuestRange::new(GuestAddress(0x2000_0000), 2 * PAGE).expect("guest range");

        // Reject misaligned and >52-bit host physical addresses.
        assert_eq!(
            ept.map(range, &[0x1001, 0x2000], RO),
            Err(HvError::InvalidRange)
        );
        assert_eq!(
            ept.map(range, &[1u64 << 52, 0x2000], RO),
            Err(HvError::InvalidRange)
        );
        // Reject GPA >= 2^48 (clamped width).
        let above_48 = GuestRange::new(GuestAddress(1u64 << 48), PAGE).expect("high guest range");
        assert_eq!(ept.map(above_48, &[0x3000], RO), Err(HvError::AddressWidth));

        // Execute-only succeeds when `execute_only == true`.
        ept.map(range, &[0x0010_0000, 0x0020_0000], PageFlags::EXECUTE)
            .expect("map execute-only");

        // Concurrent readers across threads exercise `&[AtomicU64; 512]` under
        // Stacked Borrows, Tree Borrows, and preemption.
        thread::scope(|scope| {
            for _ in 0..3 {
                let ept_ref = &ept;
                scope.spawn(move || {
                    for _ in 0..16 {
                        assert_eq!(
                            ept_ref.translate(GuestAddress(0x2000_0040)),
                            Some((0x0010_0040, PageFlags::EXECUTE))
                        );
                        assert_eq!(
                            ept_ref.translate(GuestAddress(0x2000_1abc)),
                            Some((0x0020_0abc, PageFlags::EXECUTE))
                        );
                        assert!(!ept_ref.contains(GuestAddress(0x2000_2000)));
                    }
                });
            }
        });

        ept.protect(range, RW).expect("protect RW");
        assert_eq!(
            ept.translate(GuestAddress(0x2000_0000)),
            Some((0x0010_0000, RW))
        );
        assert!(ept.unmap(range).expect("unmap"));
    }
    assert_eq!(mem.live.load(Ordering::Relaxed), 0);
}
