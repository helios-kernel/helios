#![cfg(loom)]

use alloc::alloc::{alloc_zeroed, dealloc};
use core::alloc::Layout;
use core::cell::Cell;
use core::future::Future;
use core::ops::Range;
use core::ptr::NonNull;

use helios_dma::{
    ArenaBuffer, ChunkClass, ChunkDomain, ChunkGrowth, ChunkSource, DmaArena, DmaArenas, DmaError,
    Elastic, Fixed, GrowthDemand, LentChunk,
};
use helios_hal::cpu::ProcessorId;
use helios_hal::dma::{DeviceAddress, DmaAddressing, DmaBuffer};
use helios_hal::iommu::{DmaAccess, PhysicalRange};
use helios_hal::pmm::PhysFrame;
use helios_sync::{ProgressMark, ProgressSignal};
use loom::future::block_on;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use loom::thread;

extern crate alloc;

const PAGE_BYTES: usize = PhysFrame::SIZE;

loom::thread_local! {
    static LOOM_MASK_DEPTH: Cell<usize> = Cell::new(0);
    static LOOM_PROCESSOR: Cell<u16> = Cell::new(0);
}

struct LoomInterruptMask;

impl helios_hal::critical_section::LocalInterruptMask for LoomInterruptMask {
    fn mask() -> bool {
        LOOM_MASK_DEPTH.with(|depth| {
            let prev = depth.get();
            depth.set(prev + 1);
            prev == 0
        })
    }

    unsafe fn restore(was_enabled: bool) {
        LOOM_MASK_DEPTH.with(|depth| {
            let prev = depth.get();
            assert!(prev > 0, "loom local interrupt mask depth underflowed");
            let next = prev - 1;
            depth.set(next);
            assert_eq!(
                was_enabled,
                next == 0,
                "loom local interrupt mask restore token mismatch"
            );
        });
    }
}

helios_hal::critical_section::set_local_interrupt_mask_impl!(LoomInterruptMask);

#[unsafe(no_mangle)]
extern "Rust" fn helios_current_processor() -> ProcessorId {
    LOOM_PROCESSOR.with(|id| ProcessorId::new(id.get()))
}

fn set_processor(id: u16) {
    LOOM_PROCESSOR.with(|slot| slot.set(id));
}

fn bounded_model(preemption_bound: usize, f: impl Fn() + Sync + Send + 'static) {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(preemption_bound);
    builder.check(f);
}

struct LoomRegion {
    layout: Layout,
    base: NonNull<u8>,
    chunk_bytes: usize,
    lent: Vec<AtomicBool>,
    returns: AtomicUsize,
    returned: ProgressSignal,
}

// SAFETY: `LoomRegion::base` owns an aligned heap allocation for the life of
// the region; disjoint chunk ownership is mediated by `lent`.
unsafe impl Send for LoomRegion {}
// SAFETY: All interior state in `LoomRegion` is synchronized via loom atomics.
unsafe impl Sync for LoomRegion {}

impl Drop for LoomRegion {
    fn drop(&mut self) {
        // SAFETY: allocated with `self.layout` in `LoomSource::new`.
        unsafe { dealloc(self.base.as_ptr(), self.layout) };
    }
}

#[derive(Clone)]
struct LoomSource(Arc<LoomRegion>);

impl LoomSource {
    fn new(chunk_bytes: usize, capacity: usize) -> Self {
        let layout =
            Layout::from_size_align(chunk_bytes * capacity, chunk_bytes).expect("region layout");
        // SAFETY: `layout` has non-zero size.
        let ptr = unsafe { alloc_zeroed(layout) };
        let base = NonNull::new(ptr).expect("host allocation");
        Self(Arc::new(LoomRegion {
            layout,
            base,
            chunk_bytes,
            lent: (0..capacity).map(|_| AtomicBool::new(false)).collect(),
            returns: AtomicUsize::new(0),
            returned: ProgressSignal::new(),
        }))
    }

    fn is_lent(&self, address: usize) -> bool {
        let slot = (address - self.0.base.addr().get()) / self.0.chunk_bytes;
        self.0.lent[slot].load(Ordering::Acquire)
    }

    fn returns(&self) -> usize {
        self.0.returns.load(Ordering::Acquire)
    }
}

// SAFETY: `LoomSource` lends disjoint, aligned, zeroed slices of its backing
// allocation and never re-lends a slot until `take_back`.
unsafe impl ChunkSource for LoomSource {
    fn lend(&self, bytes: usize) -> Option<LentChunk> {
        assert_eq!(bytes, self.0.chunk_bytes);
        let slot = (0..self.0.lent.len()).find(|&slot| {
            self.0.lent[slot]
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        })?;
        // SAFETY: `slot * bytes < self.0.layout.size()`.
        let ptr = unsafe { self.0.base.as_ptr().add(slot * bytes) };
        let ptr = NonNull::new(ptr).expect("non-null chunk pointer");
        Some(LentChunk::new(ptr, bytes))
    }

    fn take_back(&self, chunk: LentChunk) {
        let slot = (chunk.start() - self.0.base.addr().get()) / self.0.chunk_bytes;
        assert!(self.0.lent[slot].swap(false, Ordering::AcqRel));
        self.0.returns.fetch_add(1, Ordering::AcqRel);
        self.0.returned.signal();
    }

    fn span(&self) -> Range<usize> {
        let base = self.0.base.addr().get();
        base..base + self.0.lent.len() * self.0.chunk_bytes
    }

    fn want_chunk(&self) -> ProgressMark {
        self.0.returned.mark()
    }

    fn chunk_returned(&self, mark: ProgressMark) -> impl Future<Output = ()> + Send + '_ {
        self.0.returned.changed(mark)
    }
}

#[derive(Clone, Copy)]
struct LoomDomain;

impl ChunkDomain for LoomDomain {
    type ForeignMapping = DeviceAddress;

    fn map(&self, chunk: LentChunk, _access: DmaAccess) -> Result<DeviceAddress, DmaError> {
        Ok(DeviceAddress::new(0x1000_0000 + chunk.start() as u64))
    }

    fn unmap(&self, _chunk: LentChunk, _device: DeviceAddress) -> Result<(), DmaError> {
        Ok(())
    }

    fn map_foreign(
        &self,
        range: PhysicalRange,
        _access: DmaAccess,
    ) -> Result<Self::ForeignMapping, DmaError> {
        Ok(DeviceAddress::new(range.start))
    }

    fn physical_address(&self, bytes: &[u8]) -> Result<u64, DmaError> {
        Ok(bytes.as_ptr().addr() as u64)
    }

    fn addressing(&self) -> DmaAddressing {
        DmaAddressing::Platform
    }
}

fn page_layout(pages: usize) -> Layout {
    Layout::from_size_align(pages * PAGE_BYTES, 1).expect("layout")
}

fn allocate_waiting<S: ChunkSource, D: ChunkDomain, G: ChunkGrowth>(
    arena: &DmaArena<S, D, G>,
    layout: Layout,
) -> ArenaBuffer {
    loop {
        match arena.allocate(ChunkClass::ReadWrite, layout) {
            Ok(buf) => return buf,
            Err(DmaError::Exhausted { .. } | DmaError::Replenishing { .. }) => {}
            Err(other) => panic!("unexpected DMA error: {other}"),
        }
        let mark = arena.want_space();
        match arena.allocate(ChunkClass::ReadWrite, layout) {
            Ok(buf) => return buf,
            Err(DmaError::Exhausted { .. } | DmaError::Replenishing { .. }) => {}
            Err(other) => panic!("unexpected DMA error: {other}"),
        }
        block_on(arena.space_changed(mark));
    }
}

#[test]
fn starvation_wake_dekker_handshake_no_lost_wake() {
    bounded_model(2, || {
        let source = LoomSource::new(PAGE_BYTES, 1);
        let arena = Arc::new(DmaArena::new(source, LoomDomain, Fixed, PAGE_BYTES, 2));
        block_on(arena.reserve(ChunkClass::ReadWrite, 1)).expect("reserve");
        let held = arena
            .allocate(ChunkClass::ReadWrite, page_layout(1))
            .expect("fill chunk");

        let arena_waiter = arena.clone();
        let waiter = thread::spawn(move || {
            set_processor(1);
            let page = allocate_waiting(&arena_waiter, page_layout(1));
            drop(page);
        });

        drop(held);
        waiter.join().expect("waiter must wake without deadlock");
        assert_eq!(arena.stats().pages_in_use, 0);
    });
}

#[test]
fn replenishing_waiter_wakes_on_grow_release() {
    bounded_model(2, || {
        let source = LoomSource::new(2 * PAGE_BYTES, 1);
        let arena = Arc::new(DmaArena::new(
            source,
            LoomDomain,
            Elastic::new(Arc::new(GrowthDemand::new())),
            2 * PAGE_BYTES,
            2,
        ));

        let a1 = arena.clone();
        let t1 = thread::spawn(move || {
            set_processor(0);
            let page = allocate_waiting(&a1, page_layout(1));
            drop(page);
        });

        let a2 = arena.clone();
        let t2 = thread::spawn(move || {
            set_processor(1);
            let page = allocate_waiting(&a2, page_layout(1));
            drop(page);
        });

        t1.join().expect("t1 finished");
        t2.join().expect("t2 finished");
        assert_eq!(arena.stats().pages_in_use, 0);
    });
}

#[test]
fn allocate_racing_retire_empty_never_uses_returned_chunk() {
    bounded_model(2, || {
        let source = LoomSource::new(PAGE_BYTES, 2);
        let arena = Arc::new(DmaArena::new(
            source.clone(),
            LoomDomain,
            Elastic::new(Arc::new(GrowthDemand::new())),
            PAGE_BYTES,
            2,
        ));
        block_on(arena.reserve(ChunkClass::ReadWrite, 1)).expect("reserve");

        let a_alloc = arena.clone();
        let s_alloc = source.clone();
        let alloc_thread = thread::spawn(move || {
            set_processor(0);
            let buf = allocate_waiting(&a_alloc, page_layout(1));
            let addr = buf.as_ptr().addr();
            assert!(
                s_alloc.is_lent(addr),
                "allocated buffer points into a returned chunk"
            );
            assert_eq!(a_alloc.device_range(buf.as_ref()), Ok(buf.device_address()));
            drop(buf);
        });

        let a_retire = arena.clone();
        let retire_thread = thread::spawn(move || {
            set_processor(1);
            let _ = block_on(a_retire.retire_empty(0));
        });

        alloc_thread.join().expect("alloc thread");
        retire_thread.join().expect("retire thread");
        let _ = block_on(arena.retire_empty(0));
        assert_eq!(arena.stats().chunks, 0);
    });
}

#[test]
fn fragment_carve_detach_and_cross_thread_drop_preserve_exact_counts() {
    bounded_model(2, || {
        let source = LoomSource::new(PAGE_BYTES, 2);
        let arena = Arc::new(DmaArena::new(
            source,
            LoomDomain,
            Elastic::new(Arc::new(GrowthDemand::new())),
            PAGE_BYTES,
            2,
        ));
        let layout = Layout::from_size_align(64, 64).expect("layout");
        set_processor(0);
        let frag1 = arena
            .allocate(ChunkClass::ReadWrite, layout)
            .expect("frag1");

        let dropper = thread::spawn(move || {
            drop(frag1);
        });

        let a_retire = arena.clone();
        let detacher = thread::spawn(move || {
            set_processor(1);
            let _ = block_on(a_retire.retire_empty(0));
        });

        dropper.join().expect("dropper");
        detacher.join().expect("detacher");
        let _ = block_on(arena.retire_empty(0));
        assert_eq!(arena.stats().pages_in_use, 0);
        assert_eq!(arena.stats().chunks, 0);
    });
}

#[test]
fn concurrent_same_processor_fragment_install_and_drop() {
    bounded_model(2, || {
        let source = LoomSource::new(PAGE_BYTES, 2);
        let arena = Arc::new(DmaArena::new(
            source,
            LoomDomain,
            Elastic::new(Arc::new(GrowthDemand::new())),
            PAGE_BYTES,
            1,
        ));
        // Each fragment is > half of a 1-page run, so two concurrent
        // allocations on ProcessorId(0) race to replace the same `FragmentCache`.
        let layout = Layout::from_size_align(3000, 64).expect("layout");

        let a1 = arena.clone();
        let t1 = thread::spawn(move || {
            set_processor(0);
            let buf = allocate_waiting(&a1, layout);
            drop(buf);
        });

        let a2 = arena.clone();
        let t2 = thread::spawn(move || {
            set_processor(0);
            let buf = allocate_waiting(&a2, layout);
            drop(buf);
        });

        t1.join().expect("t1");
        t2.join().expect("t2");
        let _ = block_on(arena.retire_empty(0));
        assert_eq!(arena.stats().pages_in_use, 0);
        assert_eq!(arena.stats().chunks, 0);
    });
}

#[test]
fn concurrent_buffer_drop_and_arena_drop_drains_finishing_frees() {
    bounded_model(2, || {
        let source = LoomSource::new(PAGE_BYTES, 1);
        let arena = DmaArena::new(source.clone(), LoomDomain, Fixed, PAGE_BYTES, 1);
        block_on(arena.reserve(ChunkClass::ReadWrite, 1)).expect("reserve");
        let page = arena
            .allocate(ChunkClass::ReadWrite, page_layout(1))
            .expect("page");
        // Arm `starved` so `ArenaBuffer::drop` runs `note_empty` and
        // `wake_if_starved` after dropping `count` to zero.
        let _mark = arena.want_space();

        let dropper = thread::spawn(move || {
            drop(page);
        });

        while arena.stats().pages_in_use != 0 {
            thread::yield_now();
        }
        drop(arena);
        dropper.join().expect("dropper");
        assert_eq!(source.returns(), 1);
    });
}

#[test]
fn refused_growth_demand_signal_no_lost_wake() {
    bounded_model(2, || {
        let source = LoomSource::new(PAGE_BYTES, 1);
        let mut arenas = DmaArenas::new(source);
        let a = arenas.arena(LoomDomain, PAGE_BYTES, 2);
        let b = arenas.arena(LoomDomain, PAGE_BYTES, 2);
        let arenas = Arc::new(arenas);

        let held = a
            .allocate(ChunkClass::ReadWrite, page_layout(1))
            .expect("arena A takes the only chunk");

        let arenas_m = arenas.clone();
        let maintenance = thread::spawn(move || {
            set_processor(1);
            loop {
                let demand = arenas_m.demand_mark();
                if block_on(arenas_m.grow_refused()).is_some() {
                    break;
                }
                block_on(arenas_m.demand_changed(demand));
            }
        });

        set_processor(0);
        assert_eq!(
            b.allocate(ChunkClass::ReadWrite, page_layout(1))
                .unwrap_err(),
            DmaError::Exhausted { bytes: PAGE_BYTES }
        );

        maintenance
            .join()
            .expect("maintenance observed refused bit");
        drop(held);
    });
}

#[test]
fn speculative_claim_rollback_wakes_starved_waiter() {
    bounded_model(2, || {
        let source = LoomSource::new(4 * PAGE_BYTES, 1);
        let arena = Arc::new(DmaArena::new(source, LoomDomain, Fixed, 4 * PAGE_BYTES, 3));
        block_on(arena.reserve(ChunkClass::ReadWrite, 1)).expect("reserve");
        // Hold page 0 so 3 contiguous pages (1, 2, 3) remain free.
        let p0 = arena
            .allocate(ChunkClass::ReadWrite, page_layout(1))
            .expect("page 0");

        // T1 tries a 3-page run; T2 grabs page 1 concurrently, which can cause
        // T1 to succeed `enter(3)` and then fail bitmap claim and roll back,
        // while the main thread (wanting 2 pages) races T1's speculative
        // `enter(3)`!
        let a1 = arena.clone();
        let t1 = thread::spawn(move || {
            set_processor(0);
            let _ = a1.allocate(ChunkClass::ReadWrite, page_layout(3));
        });

        let a2 = arena.clone();
        let t2 = thread::spawn(move || {
            set_processor(1);
            // Even if `p1` is kept alive, pages 2..4 (2 contiguous pages) are
            // free once T1 releases its speculative `enter(3)`!
            a2.allocate(ChunkClass::ReadWrite, page_layout(1)).ok()
        });

        set_processor(2);
        let mark = arena.want_space();
        let buf = match arena.allocate(ChunkClass::ReadWrite, page_layout(2)) {
            Ok(buf) => buf,
            Err(DmaError::Exhausted { .. }) => {
                block_on(arena.space_changed(mark));
                allocate_waiting(&arena, page_layout(2))
            }
            Err(other) => panic!("unexpected error: {other}"),
        };
        drop(buf);

        t1.join().expect("t1");
        let keep_p1 = t2.join().expect("t2");
        drop((keep_p1, p0));
        assert_eq!(arena.stats().pages_in_use, 0);
    });
}
