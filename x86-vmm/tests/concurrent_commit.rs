//! The x86 user address space driven by real threads over host memory.
//!
//! [`Host`] is a [`Machine`] whose physical memory is the host's: a
//! frame's physical address is the address of a 4 KiB-aligned host
//! allocation, so the page tables the address space builds are ordinary
//! memory the test can walk. There is no TLB to invalidate. Everything
//! above the machine — the reservation lock, the tracker and the table
//! walk — is the code the kernel runs.

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::collections::BTreeMap;
use std::hint::spin_loop;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use helios_hal::vmm::{
    AddressSpace, AddressSpaceError, PageFlags, Translation, VirtAddr, VirtRange,
};
use helios_hal::vmm_test_harness::{
    AddressSpaceFixture, Concurrently, run_concurrent_conformance, run_conformance,
};
use helios_kernel::MemoryOwner;
use helios_x86_vmm::{Machine, USER_VA_BASE, X86UserAddressSpace};
use x86_64::structures::paging::{Page, PhysFrame, Size4KiB};
use x86_64::{PhysAddr, VirtAddr as X86VirtAddr};

const PAGE: usize = 4096;

struct Allocation {
    ptr: NonNull<u8>,
    layout: Layout,
}

// SAFETY: each `Allocation` owns a unique host heap allocation protected by
// `HostMemory::allocations`'s `Mutex` until freed or dropped.
unsafe impl Send for Allocation {}

/// Host memory standing in for a machine's physical memory.
///
/// Every frame or run is a zeroed host allocation assigned a synthetic
/// 4 KiB-aligned 52-bit physical address. Mapping physical addresses back to
/// their original `NonNull<u8>` preserves strict pointer provenance under Miri
/// (`-Zmiri-strict-provenance`) without integer-to-pointer casts.
struct HostMemory {
    root: PhysFrame,
    next_phys: AtomicUsize,
    allocations: Mutex<BTreeMap<usize, Allocation>>,
    ptr_to_phys: Mutex<BTreeMap<usize, (usize, usize)>>,
}

impl HostMemory {
    fn new() -> Self {
        let next_phys = AtomicUsize::new(0x0010_0000);
        let allocations = Mutex::new(BTreeMap::new());
        let ptr_to_phys = Mutex::new(BTreeMap::new());
        let root = allocate(&next_phys, &allocations, &ptr_to_phys, frame_layout());
        Self {
            root: host_frame(root),
            next_phys,
            allocations,
            ptr_to_phys,
        }
    }

    fn frame_pointer(&self, phys: usize) -> *mut u8 {
        let allocations = self.allocations.lock().expect("host memory lock");
        let (&base, alloc) = allocations
            .range(..=phys)
            .next_back()
            .unwrap_or_else(|| panic!("physical address {phys:#x} was never allocated"));
        let offset = phys - base;
        assert!(
            offset < alloc.layout.size(),
            "physical address {phys:#x} lies outside allocation [{base:#x}, {:#x})",
            base + alloc.layout.size()
        );
        // SAFETY: `offset < alloc.layout.size()`, so the derived pointer stays
        // within the same host allocation with its original provenance.
        unsafe { alloc.ptr.as_ptr().add(offset) }
    }

    fn physical_address(&self, pointer: NonNull<u8>) -> Option<usize> {
        let addr = pointer.addr().get();
        let map = self.ptr_to_phys.lock().expect("ptr_to_phys lock");
        let (&ptr_base, &(phys_base, size)) = map.range(..=addr).next_back()?;
        let offset = addr - ptr_base;
        (offset < size).then_some(phys_base + offset)
    }

    fn give_back(&self, phys: usize) {
        let alloc = self
            .allocations
            .lock()
            .expect("host memory lock")
            .remove(&phys)
            .unwrap_or_else(|| panic!("{phys:#x} was never handed out"));
        self.ptr_to_phys
            .lock()
            .expect("ptr_to_phys lock")
            .remove(&alloc.ptr.addr().get());
        // SAFETY: `alloc.ptr` came from `alloc_zeroed` with `alloc.layout`,
        // and the record is gone, so it is freed once.
        unsafe { dealloc(alloc.ptr.as_ptr(), alloc.layout) };
    }

    /// Whether the root table's entry above `virt` is still empty, which
    /// is to say whether a commit there has a level-3 table to build.
    fn root_entry_is_unused(&self, virt: usize) -> bool {
        let page = Page::<Size4KiB>::containing_address(X86VirtAddr::new(virt as u64));
        let root_phys = self.root.start_address().as_u64() as usize;
        let root_ptr = self.frame_pointer(root_phys).cast::<[AtomicU64; 512]>();
        // SAFETY: the root is a live 4 KiB-aligned host allocation of 512
        // 8-byte entries, accessed atomically.
        let root = unsafe { &*root_ptr };
        root[usize::from(page.p4_index())].load(Ordering::Acquire) == 0
    }
}

impl Drop for HostMemory {
    fn drop(&mut self) {
        let allocations = self.allocations.get_mut().expect("host memory lock");
        for (_, alloc) in core::mem::take(allocations) {
            // SAFETY: as in `give_back`.
            unsafe { dealloc(alloc.ptr.as_ptr(), alloc.layout) };
        }
    }
}

fn frame_layout() -> Layout {
    Layout::from_size_align(PAGE, PAGE).expect("a frame layout")
}

fn host_frame(start: usize) -> PhysFrame {
    PhysFrame::from_start_address(PhysAddr::new(start as u64))
        .expect("a host frame is 4 KiB aligned")
}

fn allocate(
    next_phys: &AtomicUsize,
    allocations: &Mutex<BTreeMap<usize, Allocation>>,
    ptr_to_phys: &Mutex<BTreeMap<usize, (usize, usize)>>,
    layout: Layout,
) -> usize {
    // SAFETY: `layout` has a non-zero size.
    let ptr = NonNull::new(unsafe { alloc_zeroed(layout) })
        .unwrap_or_else(|| panic!("the host would not lend {} bytes", layout.size()));
    let align = layout.align().max(PAGE);
    let span = layout.size().next_multiple_of(align);
    let phys = next_phys
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
            let aligned = cur.next_multiple_of(align);
            aligned.checked_add(span)
        })
        .expect("synthetic physical address space exhausted")
        .next_multiple_of(align);
    allocations
        .lock()
        .expect("host memory lock")
        .insert(phys, Allocation { ptr, layout });
    ptr_to_phys
        .lock()
        .expect("ptr_to_phys lock")
        .insert(ptr.addr().get(), (phys, layout.size()));
    phys
}

/// The machine over one [`HostMemory`], which the test keeps a handle to
/// so it can look at the tables.
struct Host(Arc<HostMemory>);

// SAFETY: every frame and run is a live host allocation until it is given
// back or the memory drops; `frame_pointer` returns a pointer derived from the
// original allocation and `physical_address` inverts it. Table frames are
// zeroed and only given back on drop.
unsafe impl Machine for Host {
    fn root_table(&self) -> PhysFrame {
        self.0.root
    }

    fn allocate_table(&self) -> Option<PhysFrame> {
        Some(host_frame(allocate(
            &self.0.next_phys,
            &self.0.allocations,
            &self.0.ptr_to_phys,
            frame_layout(),
        )))
    }

    fn frame_pointer(&self, phys: usize) -> *mut u8 {
        self.0.frame_pointer(phys)
    }

    fn physical_address(&self, pointer: NonNull<u8>) -> Option<usize> {
        self.0.physical_address(pointer)
    }

    fn allocate_frame(&self) -> Result<usize, AddressSpaceError> {
        Ok(allocate(
            &self.0.next_phys,
            &self.0.allocations,
            &self.0.ptr_to_phys,
            frame_layout(),
        ))
    }

    fn allocate_frame_beside(&self, _phys: usize) -> Result<usize, AddressSpaceError> {
        // The host is one memory node.
        Ok(allocate(
            &self.0.next_phys,
            &self.0.allocations,
            &self.0.ptr_to_phys,
            frame_layout(),
        ))
    }

    fn free_frame(&self, phys: usize) {
        self.0.give_back(phys);
    }

    fn allocate_run(&self, layout: Layout) -> Result<usize, AddressSpaceError> {
        Ok(allocate(
            &self.0.next_phys,
            &self.0.allocations,
            &self.0.ptr_to_phys,
            layout,
        ))
    }

    fn free_run(&self, phys: usize, _layout: Layout) {
        self.0.give_back(phys);
    }

    fn current_owner(&self) -> MemoryOwner {
        MemoryOwner::NONE
    }

    // The host walks the tables in memory: there is no TLB to drop.
    fn invalidate_local(&self, _range: VirtRange) {}

    fn shootdown(&self, _range: VirtRange) {}
}

/// Two processors, as far as the shootdown mask is concerned.
const PROCESSORS: usize = 2;

fn fresh_address_space() -> X86UserAddressSpace<Host> {
    X86UserAddressSpace::new(Host(Arc::new(HostMemory::new())), PROCESSORS)
}

/// How many fresh address spaces the two threads race through, in
/// batches of [`BATCH`] alive at once. With the reservation lock taken
/// out of `commit`, the two walks only have to meet inside one table's
/// check-then-store window once for the test to fail; this many rounds
/// gives a multi-core host thousands of chances.
#[cfg(miri)]
const ROUNDS: usize = 8;
#[cfg(not(miri))]
const ROUNDS: usize = 4000;
#[cfg(miri)]
const BATCH: usize = 4;
#[cfg(not(miri))]
const BATCH: usize = 500;

/// Two threads commit the two adjacent pages of one reservation, each its
/// own, at the same moment, in an address space with no table above
/// them: both walks need the same level-3, level-2 and level-1 tables,
/// and none exists yet. Afterwards every page must translate to a frame
/// of its own that holds what its committer wrote there.
#[test]
fn adjacent_commits_under_one_missing_table_keep_every_page() {
    for batch in 0..ROUNDS / BATCH {
        let rounds: Vec<_> = (0..BATCH)
            .map(|_| {
                let memory = Arc::new(HostMemory::new());
                let address_space = X86UserAddressSpace::new(Host(Arc::clone(&memory)), PROCESSORS);
                let range = address_space
                    .reserve(2 * PAGE)
                    .expect("reserve two pages in a fresh address space");
                assert_eq!(
                    range.start.raw(),
                    USER_VA_BASE,
                    "a fresh address space reserves from the bottom of its window"
                );
                assert!(
                    memory.root_entry_is_unused(range.start.raw()),
                    "the two pages must start with no table above them"
                );
                (memory, address_space, range)
            })
            .collect();
        race_commits(&rounds, batch);
        for (index, (memory, address_space, range)) in rounds.iter().enumerate() {
            let round = batch * BATCH + index;
            let mut frames = [0; 2];
            for (page, frame) in frames.iter_mut().enumerate() {
                let addr = VirtAddr::new(range.start.raw() + page * PAGE);
                *frame = committed_frame(address_space, addr, round, page);
                let ptr = memory.frame_pointer(*frame).cast::<u64>();
                // SAFETY: a live 4 KiB-aligned host frame the page's commit
                // took; both threads have finished.
                let read = unsafe { ptr.read() };
                assert_eq!(
                    read,
                    marker(round, page),
                    "round {round}: page {page} reads back another page's bytes"
                );
            }
            assert_ne!(
                frames[0], frames[1],
                "round {round}: the two pages share a frame"
            );
        }
    }
}

/// Thread `page` commits page `page` of every round's reservation and
/// writes its marker through the frame it translates to.
///
/// The threads meet at a rendezvous before each round, spun rather than
/// parked so that both leave it within a few cycles of each other and
/// their walks overlap. Neither panics while the other may be waiting
/// for it there: what goes wrong is collected and reported once both
/// have finished.
fn race_commits(rounds: &[(Arc<HostMemory>, X86UserAddressSpace<Host>, VirtRange)], batch: usize) {
    let flags = PageFlags::READ | PageFlags::WRITE;
    let arrived = AtomicUsize::new(0);
    let failures = Mutex::new(Vec::new());
    thread::scope(|scope| {
        for page in 0..2 {
            let arrived = &arrived;
            let failures = &failures;
            scope.spawn(move || {
                for (index, (memory, address_space, range)) in rounds.iter().enumerate() {
                    let round = batch * BATCH + index;
                    arrived.fetch_add(1, Ordering::AcqRel);
                    while arrived.load(Ordering::Acquire) < 2 * (index + 1) {
                        spin_loop();
                    }
                    let mine = VirtRange::new(VirtAddr::new(range.start.raw() + page * PAGE), PAGE);
                    if let Err(error) = address_space.commit(mine, flags) {
                        let failure = format!("round {round}: page {page} commit failed: {error}");
                        failures.lock().expect("failure list").push(failure);
                        continue;
                    }
                    match address_space.translate(mine.start) {
                        Translation::Committed { frame, .. } => {
                            let ptr = memory.frame_pointer(frame.phys_addr()).cast::<u64>();
                            // SAFETY: the frame is a live 4 KiB-aligned host
                            // allocation this page's commit just took, and only
                            // this thread touches it.
                            unsafe { ptr.write(marker(round, page)) };
                        }
                        other => {
                            let failure = format!(
                                "round {round}: page {page} translates as {other:?} right after \
                                 its commit"
                            );
                            failures.lock().expect("failure list").push(failure);
                        }
                    }
                }
            });
        }
    });
    let failures = failures.into_inner().expect("failure list");
    assert!(
        failures.is_empty(),
        "{} of {} commits went wrong; the first: {}",
        failures.len(),
        2 * rounds.len(),
        failures[0]
    );
}

/// The frame `addr` translates to, which a commit of it must have left.
fn committed_frame(
    address_space: &X86UserAddressSpace<Host>,
    addr: VirtAddr,
    round: usize,
    page: usize,
) -> usize {
    match address_space.translate(addr) {
        Translation::Committed { frame, .. } => frame.phys_addr(),
        other => panic!(
            "round {round}: page {page} at {:#x} was committed but translates as {other:?}",
            addr.raw()
        ),
    }
}

fn marker(round: usize, page: usize) -> u64 {
    ((round as u64) << 1) | page as u64
}

/// Runs both closures on threads of their own.
struct Threads;

impl Concurrently for Threads {
    fn join<A, B>(&self, first: A, second: B)
    where
        A: FnOnce() + Send,
        B: FnOnce() + Send,
    {
        thread::scope(|scope| {
            scope.spawn(first);
            scope.spawn(second);
        });
    }
}

/// The conformance suite every address space passes. Committed pages are
/// not mapped on the host, so the harness does not write through them.
#[test]
fn address_space_conformance() {
    run_conformance(AddressSpaceFixture {
        fresh: fresh_address_space,
        verify_writes: false,
    });
}

#[test]
fn address_space_concurrent_conformance() {
    run_concurrent_conformance(fresh_address_space, &Threads);
}
