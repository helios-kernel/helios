use alloc::alloc::{alloc_zeroed, dealloc};
use alloc::sync::Weak;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex as StdMutex;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use futures_lite::future::block_on;
use helios_hal::cpu::ProcessorId;

use super::*;

mod test_interrupt_mask {
    use core::cell::Cell;

    std::thread_local! {
        static LOCAL_DEPTH: Cell<usize> = const { Cell::new(0) };
    }

    pub(crate) struct CountingInterruptMask;

    impl helios_hal::critical_section::LocalInterruptMask for CountingInterruptMask {
        fn mask() -> bool {
            LOCAL_DEPTH.with(|depth| {
                let prev = depth.get();
                depth.set(prev + 1);
                prev == 0
            })
        }

        unsafe fn restore(was_enabled: bool) {
            LOCAL_DEPTH.with(|depth| {
                let prev = depth.get();
                assert!(prev > 0, "local interrupt mask depth underflowed");
                let next = prev - 1;
                depth.set(next);
                assert_eq!(
                    was_enabled,
                    next == 0,
                    "local interrupt mask restore token did not match nesting depth"
                );
            });
        }
    }

    helios_hal::critical_section::set_local_interrupt_mask_impl!(CountingInterruptMask);
}

mod test_processor_identity {
    use super::*;

    std::thread_local! {
        static CURRENT: Cell<Option<ProcessorId>> = const { Cell::new(None) };
    }

    pub(crate) fn set(processor: ProcessorId) {
        CURRENT.with(|slot| slot.set(Some(processor)));
    }

    #[unsafe(no_mangle)]
    extern "Rust" fn helios_current_processor() -> ProcessorId {
        CURRENT.with(|slot| slot.get().unwrap_or(ProcessorId::new(0)))
    }
}

/// `2^64` divided by the golden ratio, as a source of test noise.
const NOISE_MULTIPLIER: u64 = 0x9E37_79B9_7F4A_7C15;

/// What a source or a domain did to a chunk, by the chunk's address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Lend(usize),
    Map(usize),
    Unmap(usize),
    TakeBack(usize),
}

/// One aligned host block of `capacity` chunks, lent out one chunk at
/// a time, followed by a guard chunk the arena never owns, so a test
/// can build a slice that runs past the last chunk's end without
/// leaving allocated memory. A chunk returned is not freed to the
/// host: the block lives as long as the source does.
struct Region {
    layout: Layout,
    base: NonNull<u8>,
    chunk_bytes: usize,
    lent: Vec<AtomicBool>,
    mapped: Vec<AtomicBool>,
    lends: AtomicUsize,
    returns: AtomicUsize,
    log: StdMutex<Vec<Event>>,
    /// Raised for every chunk that comes back.
    returned: ProgressSignal,
}

// SAFETY: `Region::base` owns an aligned heap allocation for the life of the
// `Region`, and chunks are handed out exclusively via `lent` CAS.
unsafe impl Send for Region {}
// SAFETY: Shared access to `Region` synchronizes chunk ownership via `lent`,
// `mapped`, and `log`.
unsafe impl Sync for Region {}

impl Region {
    fn base_addr(&self) -> usize {
        self.base.addr().get()
    }

    fn slot(&self, start: usize) -> usize {
        let base = self.base_addr();
        assert!(
            start >= base && (start - base).is_multiple_of(self.chunk_bytes),
            "{start:#x} is not a chunk of this region"
        );
        (start - base) / self.chunk_bytes
    }

    fn ptr_at(&self, byte_offset: usize) -> NonNull<u8> {
        assert!(byte_offset < self.layout.size());
        // SAFETY: `byte_offset < self.layout.size()`, so `add` stays within
        // the `Region` allocation.
        let ptr = unsafe { self.base.as_ptr().add(byte_offset) };
        // SAFETY: `self.base` is non-null and `ptr` is within the same
        // allocation.
        unsafe { NonNull::new_unchecked(ptr) }
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        // SAFETY: `new` allocated the block with `self.layout`.
        unsafe { dealloc(self.base.as_ptr(), self.layout) };
    }
}

#[derive(Clone)]
struct TestSource(Arc<Region>);

impl TestSource {
    fn new(chunk_bytes: usize, capacity: usize) -> Self {
        let layout = Layout::from_size_align(chunk_bytes * (capacity + 1), chunk_bytes)
            .expect("region layout");
        // SAFETY: `layout` has non-zero size (`chunk_bytes >= PAGE_BYTES`).
        let block = unsafe { alloc_zeroed(layout) };
        let base = NonNull::new(block).expect("host memory");
        Self(Arc::new(Region {
            layout,
            base,
            chunk_bytes,
            lent: (0..capacity).map(|_| AtomicBool::new(false)).collect(),
            mapped: (0..capacity).map(|_| AtomicBool::new(false)).collect(),
            lends: AtomicUsize::new(0),
            returns: AtomicUsize::new(0),
            log: StdMutex::new(Vec::new()),
            returned: ProgressSignal::new(),
        }))
    }

    fn lends(&self) -> usize {
        self.0.lends.load(Ordering::SeqCst)
    }

    fn returns(&self) -> usize {
        self.0.returns.load(Ordering::SeqCst)
    }

    fn log(&self) -> Vec<Event> {
        self.0.log.lock().expect("the log").clone()
    }

    fn record(&self, event: Event) {
        self.0.log.lock().expect("the log").push(event);
    }

    /// Whether the chunk holding `address` is lent right now.
    fn is_lent(&self, address: usize) -> bool {
        let slot = (address - self.0.base_addr()) / self.0.chunk_bytes;
        self.0.lent[slot].load(Ordering::SeqCst)
    }

    /// The provenance-preserving pointer to the first byte of chunk `slot`.
    fn chunk_ptr(&self, slot: usize) -> NonNull<u8> {
        self.0.ptr_at(slot * self.0.chunk_bytes)
    }

    /// The kernel address of the first byte of chunk `slot`.
    fn chunk_start(&self, slot: usize) -> usize {
        self.chunk_ptr(slot).addr().get()
    }
}

// SAFETY: `TestSource` hands out disjoint, `chunk_bytes`-aligned, zeroed
// slices of its live `Region` allocation via atomic `lent` CAS, never re-lends
// a slot until `take_back`, and keeps the backing allocation live until every
// clone of `TestSource` drops.
unsafe impl ChunkSource for TestSource {
    fn lend(&self, bytes: usize) -> Option<LentChunk> {
        assert_eq!(bytes, self.0.chunk_bytes, "a lend of the wrong size");
        let slot = (0..self.0.lent.len()).find(|&slot| {
            self.0.lent[slot]
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        })?;
        self.0.lends.fetch_add(1, Ordering::SeqCst);
        let ptr = self.chunk_ptr(slot);
        self.record(Event::Lend(ptr.addr().get()));
        Some(LentChunk::new(ptr, bytes))
    }

    fn take_back(&self, chunk: LentChunk) {
        let slot = self.0.slot(chunk.start());
        assert!(
            !self.0.mapped[slot].load(Ordering::SeqCst),
            "the chunk at {:#x} went back while a domain still mapped it",
            chunk.start()
        );
        assert!(
            self.0.lent[slot].swap(false, Ordering::SeqCst),
            "the chunk at {:#x} went back without being lent",
            chunk.start()
        );
        self.0.returns.fetch_add(1, Ordering::SeqCst);
        self.record(Event::TakeBack(chunk.start()));
        self.0.returned.signal();
    }

    fn span(&self) -> Range<usize> {
        let base = self.0.base_addr();
        base..base + self.0.lent.len() * self.0.chunk_bytes
    }

    fn want_chunk(&self) -> ProgressMark {
        self.0.returned.mark()
    }

    fn chunk_returned(&self, mark: ProgressMark) -> impl Future<Output = ()> + Send + '_ {
        self.0.returned.changed(mark)
    }
}

/// The device's address of the chunk at `start`: not the host address.
fn device_of(start: usize) -> u64 {
    0x8000_0000_0000 + start as u64
}

/// Maps each chunk at `device_of` its address, and checks the arena's
/// state at every call: a chunk is not in the chunk map while the
/// domain maps or unmaps it.
struct TestDomain<G: ChunkGrowth> {
    source: TestSource,
    arena: Weak<TestArena<G>>,
    /// Class of the last map, per request: what the arena asked for.
    accesses: StdMutex<Vec<DmaAccess>>,
}

type TestArena<G> = DmaArena<TestSource, TestDomain<G>, G>;

impl<G: ChunkGrowth> TestDomain<G> {
    /// The arena, unless it is being dropped.
    fn arena(&self) -> Option<Arc<TestArena<G>>> {
        self.arena.upgrade()
    }
}

impl<G: ChunkGrowth> ChunkDomain for TestDomain<G> {
    type ForeignMapping = DeviceAddress;

    fn map(&self, chunk: LentChunk, access: DmaAccess) -> Result<DeviceAddress, DmaError> {
        if let Some(arena) = self.arena() {
            assert_eq!(
                arena.map.lookup(chunk.start()),
                None,
                "the chunk at {:#x} resolved before the domain mapped it",
                chunk.start()
            );
        }
        self.accesses.lock().expect("accesses").push(access);
        self.source.0.mapped[self.source.0.slot(chunk.start())].store(true, Ordering::SeqCst);
        self.source.record(Event::Map(chunk.start()));
        Ok(DeviceAddress::new(device_of(chunk.start())))
    }

    fn unmap(&self, chunk: LentChunk, device: DeviceAddress) -> Result<(), DmaError> {
        assert_eq!(device.get(), device_of(chunk.start()));
        if let Some(arena) = self.arena() {
            assert_eq!(
                arena.map.lookup(chunk.start()),
                None,
                "the chunk at {:#x} still resolved when the domain unmapped it",
                chunk.start()
            );
        }
        self.source.0.mapped[self.source.0.slot(chunk.start())].store(false, Ordering::SeqCst);
        self.source.record(Event::Unmap(chunk.start()));
        Ok(())
    }

    fn map_foreign(
        &self,
        range: PhysicalRange,
        _access: DmaAccess,
    ) -> Result<Self::ForeignMapping, DmaError> {
        Ok(DeviceAddress::new(device_of(range.start as usize)))
    }

    fn physical_address(&self, bytes: &[u8]) -> Result<u64, DmaError> {
        Ok(bytes.as_ptr().addr() as u64)
    }

    fn addressing(&self) -> DmaAddressing {
        DmaAddressing::Platform
    }
}

/// An arena with no chunk, over a source of `capacity` chunks.
fn empty_arena<G: ChunkGrowth>(
    chunk_bytes: usize,
    capacity: usize,
    growth: G,
    processors: usize,
) -> (Arc<TestArena<G>>, TestSource) {
    let source = TestSource::new(chunk_bytes, capacity);
    let arena = Arc::new_cyclic(|weak| {
        DmaArena::new(
            source.clone(),
            TestDomain {
                source: source.clone(),
                arena: weak.clone(),
                accesses: StdMutex::new(Vec::new()),
            },
            growth,
            chunk_bytes,
            processors,
        )
    });
    (arena, source)
}

/// A [`Fixed`] arena of one chunk per entry of `classes`, over a source
/// that has no other.
fn arena(
    chunk_bytes: usize,
    classes: &[ChunkClass],
    processors: usize,
) -> (Arc<TestArena<Fixed>>, TestSource) {
    let (arena, source) = empty_arena(chunk_bytes, classes.len(), Fixed, processors);
    for &class in classes {
        block_on(arena.reserve(class, 1)).expect("host memory");
    }
    (arena, source)
}

fn pages(count: usize) -> Layout {
    Layout::from_size_align(count * PAGE_BYTES, 1).expect("layout")
}

/// The bits set in every bitmap, less the padding past each chunk's
/// last page.
fn bitmap_pages_in_use<S: ChunkSource, D: ChunkDomain, G: ChunkGrowth>(
    arena: &DmaArena<S, D, G>,
) -> usize {
    (0..arena.counters.slots.load(Ordering::Acquire))
        .map(|slot| {
            let chunk = arena.chunk(slot);
            let set: usize = chunk
                .bitmap
                .iter()
                .map(|word| word.load(Ordering::Acquire).count_ones() as usize)
                .sum();
            set - (chunk.bitmap.len() * WORD_PAGES - chunk.pages as usize)
        })
        .sum()
}

fn chunk_range<S: ChunkSource, D: ChunkDomain, G: ChunkGrowth>(
    arena: &DmaArena<S, D, G>,
    slot: usize,
) -> (usize, usize) {
    let base = arena.chunk(slot).base.load(Ordering::Relaxed).addr();
    (base, base + arena.chunk_bytes())
}

#[test]
fn allocations_stay_inside_a_chunk_and_no_run_crosses_one() {
    let chunk_bytes = 16 * PAGE_BYTES;
    let (arena, _) = arena(chunk_bytes, &[ChunkClass::ReadWrite; 3], 1);

    let mut held = Vec::new();
    let mut sizes = [1, 3, 5, 2, 7, 4, 6].into_iter().cycle();
    loop {
        let want = sizes.next().expect("cycle");
        match arena.allocate(ChunkClass::ReadWrite, pages(want)) {
            Ok(buffer) => held.push((buffer, want)),
            Err(DmaError::Exhausted { .. }) => break,
            Err(other) => panic!("{other}"),
        }
    }
    assert!(held.len() > 6, "three chunks hold more than one run each");

    let mut runs = Vec::new();
    for (buffer, want) in &held {
        let start = buffer.as_ptr().addr();
        let end = start + want * PAGE_BYTES;
        let inside = (0..3).any(|slot| {
            let (base, limit) = chunk_range(&arena, slot);
            base <= start && end <= limit
        });
        assert!(inside, "the run {start:#x}..{end:#x} crosses a chunk");
        assert_eq!(start % PAGE_BYTES, 0);
        runs.push((start, end));
    }
    runs.sort_unstable();
    for pair in runs.windows(2) {
        assert!(pair[0].1 <= pair[1].0, "runs overlap: {pair:x?}");
    }
    let held_pages: usize = held.iter().map(|(_, want)| want).sum();
    assert_eq!(arena.stats().pages_in_use, held_pages);
    assert_eq!(bitmap_pages_in_use(&arena), held_pages);

    // A run larger than a chunk is refused outright, not split.
    assert_eq!(
        arena
            .allocate(ChunkClass::ReadWrite, pages(17))
            .unwrap_err(),
        DmaError::TooLarge {
            bytes: 17 * PAGE_BYTES,
            limit: chunk_bytes
        }
    );
    assert_eq!(
        arena
            .allocate(
                ChunkClass::ReadWrite,
                Layout::from_size_align(0, 1).unwrap()
            )
            .unwrap_err(),
        DmaError::InvalidLength {
            bytes: 0,
            required_multiple: 1
        }
    );
}

#[test]
fn a_run_spanning_bitmap_words_starts_on_a_word_and_stays_in_its_chunk() {
    // A chunk is four bitmap words (256 pages); a 100-page run takes two.
    let chunk_bytes = 256 * PAGE_BYTES;
    let (arena, _) = arena(chunk_bytes, &[ChunkClass::ReadWrite; 2], 1);

    let one = arena
        .allocate(ChunkClass::ReadWrite, pages(1))
        .expect("one page");
    let first = arena
        .allocate(ChunkClass::ReadWrite, pages(100))
        .expect("one run");
    let (base, _) = chunk_range(&arena, 0);
    assert_eq!(
        first.as_ptr().addr() - base,
        WORD_PAGES * PAGE_BYTES,
        "the first word is partly used, so the run starts at the second"
    );
    let mut runs = vec![first];
    while let Ok(run) = arena.allocate(ChunkClass::ReadWrite, pages(100)) {
        runs.push(run);
    }
    assert_eq!(runs.len(), 3, "one run in chunk 0 and two in chunk 1");
    for run in &runs {
        let start = run.as_ptr().addr();
        let end = start + 100 * PAGE_BYTES;
        assert!((0..2).any(|slot| {
            let (base, limit) = chunk_range(&arena, slot);
            base <= start && end <= limit
        }));
    }
    assert_eq!(arena.stats().pages_in_use, 301);
    assert_eq!(bitmap_pages_in_use(&arena), 301);
    drop(one);
}

#[test]
fn an_aligned_run_starts_on_its_alignment() {
    let (arena, _) = arena(64 * PAGE_BYTES, &[ChunkClass::ReadWrite], 1);
    let _spacer = arena
        .allocate(ChunkClass::ReadWrite, pages(1))
        .expect("spacer");
    let layout = Layout::from_size_align(PAGE_BYTES, 4 * PAGE_BYTES).expect("layout");
    let run = arena
        .allocate(ChunkClass::ReadWrite, layout)
        .expect("aligned page");
    assert_eq!(run.as_ptr().addr() % (4 * PAGE_BYTES), 0);
}

#[test]
fn a_page_comes_back_zeroed_after_the_device_wrote_it() {
    let (arena, _) = arena(4 * PAGE_BYTES, &[ChunkClass::ReadWrite], 1);
    let mut buffer = arena
        .allocate(ChunkClass::ReadWrite, pages(1))
        .expect("a page");
    buffer.as_mut().fill(0xaa);
    let address = buffer.as_ptr().addr();
    drop(buffer);
    let again = arena
        .allocate(ChunkClass::ReadWrite, pages(1))
        .expect("the page again");
    assert_eq!(
        again.as_ptr().addr(),
        address,
        "the freed page is the first fit"
    );
    assert!(again.as_ref().iter().all(|&byte| byte == 0));
}

#[test]
fn an_overwritten_allocation_leaves_the_pages_as_the_device_left_them() {
    let (arena, _) = arena(4 * PAGE_BYTES, &[ChunkClass::ReadWrite], 1);
    let mut buffer = arena
        .allocate(ChunkClass::ReadWrite, pages(2))
        .expect("two pages");
    buffer.as_mut().fill(0xaa);
    let address = buffer.as_ptr().addr();
    drop(buffer);

    let again = arena
        .allocate_overwritten(ChunkClass::ReadWrite, pages(2))
        .expect("the pages again");
    assert_eq!(
        again.as_ptr().addr(),
        address,
        "the freed pages are the first fit"
    );
    assert_eq!(again.len(), 2 * PAGE_BYTES);
    assert!(
        again.as_ref().iter().all(|&byte| byte == 0xaa),
        "an overwritten allocation does not pay for a zeroing pass"
    );
    drop(again);

    // The zeroing allocation still zeroes what the other left.
    let zeroed = arena
        .allocate(ChunkClass::ReadWrite, pages(2))
        .expect("the pages once more");
    assert_eq!(zeroed.as_ptr().addr(), address);
    assert!(zeroed.as_ref().iter().all(|&byte| byte == 0));
    assert_eq!(arena.max_run_bytes(), 4 * PAGE_BYTES);
}

#[test]
fn a_chunk_serves_only_its_class() {
    let (arena, _) = arena(
        4 * PAGE_BYTES,
        &[ChunkClass::Read, ChunkClass::ReadWrite],
        1,
    );
    let (read_base, read_end) = chunk_range(&arena, 0);
    let buffer = arena
        .allocate(ChunkClass::ReadWrite, pages(1))
        .expect("read-write page");
    let address = buffer.as_ptr().addr();
    assert!(
        !(read_base..read_end).contains(&address),
        "a read-write page came out of a read chunk"
    );
    assert_eq!(
        arena.allocate(ChunkClass::Resident, pages(1)).unwrap_err(),
        DmaError::Exhausted { bytes: PAGE_BYTES }
    );
}

#[test]
fn device_range_refuses_what_is_not_inside_one_chunk_of_this_arena() {
    let chunk_bytes = 4 * PAGE_BYTES;
    let (arena, source) = arena(chunk_bytes, &[ChunkClass::ReadWrite; 2], 1);
    let (other, _) = self::arena(chunk_bytes, &[ChunkClass::ReadWrite], 1);

    let buffer = arena
        .allocate(ChunkClass::ReadWrite, pages(1))
        .expect("a page");
    assert_eq!(
        arena.device_range(buffer.as_ref()),
        Ok(buffer.device_address()),
        "a buffer's own bytes resolve to its device address"
    );
    let (base, limit) = chunk_range(&arena, 0);
    let offset = buffer.as_ptr().addr() - base;
    assert_eq!(
        buffer.device_address().get(),
        device_of(base) + offset as u64
    );

    // The heap.
    let heap = vec![0_u8; PAGE_BYTES];
    assert_eq!(
        arena.device_range(&heap),
        Err(DmaError::Unreachable {
            address: heap.as_ptr().addr(),
            bytes: PAGE_BYTES
        })
    );

    // Another arena's chunk.
    let foreign = other
        .allocate(ChunkClass::ReadWrite, pages(1))
        .expect("a page");
    assert!(matches!(
        arena.device_range(foreign.as_ref()),
        Err(DmaError::Unreachable { .. })
    ));
    assert!(other.device_range(foreign.as_ref()).is_ok());

    // A slice that ends exactly at the chunk's end is whole; one byte
    // further, into the next chunk / guard region, is refused.
    let last_page_ptr = source.0.ptr_at(chunk_bytes - PAGE_BYTES).as_ptr();
    // SAFETY: `last_page_ptr..last_page_ptr + PAGE_BYTES` is the last
    // unallocated page of chunk 0 inside `TestSource`'s live zeroed host
    // allocation.
    let whole = unsafe { core::slice::from_raw_parts(last_page_ptr, PAGE_BYTES) };
    // SAFETY: `TestSource` allocates an extra guard chunk after the chunks it
    // lends, so extending one byte past `limit` stays within the same live
    // zeroed host allocation and aliases no allocated buffer.
    let past = unsafe { core::slice::from_raw_parts(last_page_ptr, PAGE_BYTES + 1) };
    assert_eq!(
        arena.device_range(whole),
        Ok(DeviceAddress::new(
            device_of(base) + (chunk_bytes - PAGE_BYTES) as u64
        ))
    );
    assert_eq!(
        arena.device_range(past),
        Err(DmaError::Unreachable {
            address: limit - PAGE_BYTES,
            bytes: PAGE_BYTES + 1
        })
    );
}

#[test]
fn pages_allocated_on_one_thread_and_freed_on_another_leave_every_count_exact() {
    let threads = if cfg!(miri) { 2 } else { 8 };
    let rounds = if cfg!(miri) { 6 } else { 3000 };
    let chunks = if cfg!(miri) { 2 } else { 8 };
    let chunk_bytes = if cfg!(miri) {
        128 * PAGE_BYTES
    } else {
        256 * PAGE_BYTES
    };
    let classes = vec![ChunkClass::ReadWrite; chunks];
    let (arena, source) = arena(chunk_bytes, &classes, threads);

    let (senders, receivers): (Vec<_>, Vec<_>) = (0..threads)
        .map(|_| mpsc::channel::<(ArenaBuffer, u8)>())
        .unzip();
    let all_sent = AtomicUsize::new(0);
    thread::scope(|scope| {
        for (me, receiver) in receivers.into_iter().enumerate() {
            let arena = &arena;
            let all_sent = &all_sent;
            let next = senders[(me + 1) % threads].clone();
            scope.spawn(move || {
                test_processor_identity::set(ProcessorId::new(me as u16));
                let check = |(buffer, tag): (ArenaBuffer, u8)| {
                    if cfg!(miri) {
                        assert!(
                            buffer
                                .as_ref()
                                .chunks(PAGE_BYTES)
                                .all(|page| page[0] == tag && page[page.len() - 1] == tag),
                            "a buffer's bytes were written by someone else"
                        );
                    } else {
                        assert!(
                            buffer.as_ref().iter().all(|&byte| byte == tag),
                            "a buffer's bytes were written by someone else"
                        );
                    }
                };
                let mut random = (me as u64 + 1).wrapping_mul(NOISE_MULTIPLIER);
                let mut sent = 0;
                while sent < rounds {
                    for received in receiver.try_iter() {
                        check(received);
                    }
                    random ^= random << 13;
                    random ^= random >> 7;
                    random ^= random << 17;
                    let run = if random.is_multiple_of(if cfg!(miri) { 4 } else { 16 }) {
                        70
                    } else {
                        2 + (random >> 8) as usize % 8
                    };
                    let bytes = run * PAGE_BYTES - (random >> 20) as usize % 100;
                    let layout = Layout::from_size_align(bytes, 1).expect("layout");
                    match arena.allocate(ChunkClass::ReadWrite, layout) {
                        Ok(mut buffer) => {
                            let tag = 1 + (sent % 250) as u8;
                            buffer.as_mut().fill(tag);
                            next.send((buffer, tag)).expect("the receiver is alive");
                            sent += 1;
                        }
                        Err(DmaError::Exhausted { .. }) => thread::yield_now(),
                        Err(other) => panic!("{other}"),
                    }
                }
                all_sent.fetch_add(1, Ordering::AcqRel);
                while all_sent.load(Ordering::Acquire) < threads {
                    for received in receiver.try_iter() {
                        check(received);
                    }
                    thread::yield_now();
                }
                for received in receiver.try_iter() {
                    check(received);
                }
            });
        }
    });
    drop(senders);

    let stats = arena.stats();
    assert_eq!(stats.pages_in_use, 0);
    assert_eq!(bitmap_pages_in_use(&arena), 0);
    assert_eq!(stats.empty_chunks, chunks);
    assert_eq!(
        stats.noted_empty_chunks, chunks,
        "every chunk that went empty is in the empty set"
    );
    for slot in 0..chunks {
        assert_eq!(
            arena.chunk(slot).state.load(Ordering::Acquire),
            ChunkClass::ReadWrite.state_bits(),
            "a chunk's state is its class and a count of zero"
        );
    }
    drop(arena);
    assert_eq!(source.returns(), chunks);
}

#[test]
fn chunk_map_readers_racing_leaf_publication_never_miss_a_live_chunk() {
    const CHUNK: usize = PAGE_BYTES;
    const STEP: usize = LEAF_CHUNKS / 2;
    let keys = if cfg!(miri) { 8 } else { 128 };
    let readers = if cfg!(miri) { 2 } else { 4 };
    let address = |key: usize| (1 + key * STEP) * CHUNK;
    let device = |key: usize| 0x1000 * (key as u64 + 1);
    let map = ChunkMap::new(CHUNK..address(keys), CHUNK);
    assert_eq!(map.root.len(), keys / 2, "a root sized from the span");

    let published = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let passes = AtomicUsize::new(0);
    with_grow(|grow| {
        thread::scope(|scope| {
            for _ in 0..readers {
                scope.spawn(|| {
                    loop {
                        let live = published.load(Ordering::Acquire);
                        for key in 0..live {
                            assert_eq!(
                                map.lookup(address(key)),
                                Some(device(key)),
                                "a live chunk went missing while a leaf was published"
                            );
                        }
                        passes.fetch_add(1, Ordering::Relaxed);
                        if stop.load(Ordering::Relaxed) {
                            break;
                        }
                        thread::yield_now();
                    }
                });
            }
            for key in 0..keys - 1 {
                let seen = passes.load(Ordering::Relaxed);
                map.insert(grow, address(key), device(key));
                published.store(key + 1, Ordering::Release);
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                while passes.load(Ordering::Relaxed) == seen {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "no reader finished a pass: they stopped on a failed lookup"
                    );
                    thread::yield_now();
                }
            }
            stop.store(true, Ordering::Relaxed);
        });
        for key in 0..keys - 1 {
            assert_eq!(map.lookup(address(key)), Some(device(key)));
            assert_eq!(
                map.lookup(address(key) + CHUNK - 1),
                Some(device(key)),
                "an address anywhere in the chunk resolves to it"
            );
        }
        assert_eq!(map.lookup(address(keys - 1)), None);
    });
}

#[test]
fn a_returned_chunk_no_longer_resolves() {
    const CHUNK: usize = 4 * PAGE_BYTES;
    let map = ChunkMap::new(CHUNK..CHUNK * 8, CHUNK);
    with_grow(|grow| {
        map.insert(grow, 2 * CHUNK, 0x7000);
        map.insert(grow, 3 * CHUNK, 0x8000);
        assert_eq!(map.lookup(2 * CHUNK + 5), Some(0x7000));
        map.remove(grow, 2 * CHUNK);
        assert_eq!(map.lookup(2 * CHUNK + 5), None, "the removed chunk");
        assert_eq!(map.lookup(3 * CHUNK), Some(0x8000), "its neighbour stays");
        map.insert(grow, 2 * CHUNK, 0x9000);
        assert_eq!(map.lookup(2 * CHUNK), Some(0x9000));
        assert_eq!(map.lookup(CHUNK - 1), None);
        assert_eq!(map.lookup(CHUNK * 8), None);
        assert_eq!(map.lookup(0), None);
    });
}

/// Runs `body` holding a `grow` guard of a lock of its own, for the
/// tests of the chunk map alone.
fn with_grow<R>(body: impl FnOnce(&GrowGuard<'_>) -> R) -> R {
    let lock = Mutex::new(GrowState {
        retired_slots: Vec::new(),
    });
    let waiters = SpaceWaiters {
        starved: AtomicBool::new(false),
        space: ProgressSignal::new(),
    };
    let guard = GrowGuard {
        state: ManuallyDrop::new(block_on(lock.lock())),
        waiters: &waiters,
    };
    body(&guard)
}

#[test]
#[should_panic(expected = "dropped with 1 live pages in 1 of its 1 chunks")]
#[cfg_attr(
    miri,
    ignore = "intentionally leaks arena metadata on panic with live buffers"
)]
fn dropping_an_arena_with_a_live_page_panics() {
    let (arena, _) = arena(4 * PAGE_BYTES, &[ChunkClass::ReadWrite], 1);
    let _page = arena
        .allocate(ChunkClass::ReadWrite, pages(1))
        .expect("a page");
    drop(arena);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "intentionally leaks arena metadata on panic with live buffers"
)]
fn a_page_that_outlives_its_arena_frees_into_a_chunk_the_panic_left_alone() {
    let (arena, source) = arena(4 * PAGE_BYTES, &[ChunkClass::ReadWrite], 1);
    let mut page = arena
        .allocate(ChunkClass::ReadWrite, pages(1))
        .expect("a page");
    assert!(catch_unwind(AssertUnwindSafe(move || drop(arena))).is_err());
    assert_eq!(
        source.returns(),
        0,
        "a chunk with a live page is not given back"
    );
    page.as_mut().fill(1);
    drop(page);
}

/// How long a test waits for a parked thread before it calls the wake
/// lost. A wake that works arrives in microseconds.
const LOST_WAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Allocates one page by the space protocol: on a refusal, arm, ask
/// again, and park only if refused again. `parked` counts the threads
/// between the second refusal and their wake.
fn allocate_waiting<S: ChunkSource, D: ChunkDomain, G: ChunkGrowth>(
    arena: &DmaArena<S, D, G>,
    parked: &AtomicUsize,
    about_to_park: impl Fn(),
) -> ArenaBuffer {
    loop {
        match arena.allocate(ChunkClass::ReadWrite, pages(1)) {
            Ok(buffer) => return buffer,
            Err(DmaError::Exhausted { .. } | DmaError::Replenishing { .. }) => {}
            Err(other) => panic!("{other}"),
        }
        let mark = arena.want_space();
        match arena.allocate(ChunkClass::ReadWrite, pages(1)) {
            Ok(buffer) => return buffer,
            Err(DmaError::Exhausted { .. } | DmaError::Replenishing { .. }) => {}
            Err(other) => panic!("{other}"),
        }
        parked.fetch_add(1, Ordering::SeqCst);
        about_to_park();
        block_on(arena.space_changed(mark));
        parked.fetch_sub(1, Ordering::SeqCst);
    }
}

#[test]
fn a_refused_allocator_parks_and_a_free_on_another_thread_releases_it() {
    let (arena, _) = arena(4 * PAGE_BYTES, &[ChunkClass::ReadWrite], 1);
    let held: Vec<_> = (0..4)
        .map(|_| {
            arena
                .allocate(ChunkClass::ReadWrite, pages(1))
                .expect("a page")
        })
        .collect();

    let (parking, parked_signal) = mpsc::channel();
    let (done, finished) = mpsc::channel();
    let waiter = {
        let arena = arena.clone();
        thread::spawn(move || {
            test_processor_identity::set(ProcessorId::new(0));
            let parked = AtomicUsize::new(0);
            let page = allocate_waiting(&arena, &parked, || {
                parking.send(()).expect("the test is listening");
            });
            done.send(()).expect("the test is listening");
            drop(page);
        })
    };
    parked_signal
        .recv_timeout(LOST_WAKE_TIMEOUT)
        .expect("the allocator was refused at a full arena");
    assert!(arena.short_of_space(), "the refusal armed the arena");
    assert!(
        finished.recv_timeout(Duration::from_millis(50)).is_err(),
        "the allocator found a page in a full arena"
    );

    let mut held = held.into_iter();
    drop(held.next());
    finished
        .recv_timeout(LOST_WAKE_TIMEOUT)
        .expect("a free on another thread did not release the parked allocator");
    waiter.join().expect("the waiter finished");
    assert!(!arena.short_of_space(), "the free cleared the flag");
    drop(held);
}

#[test]
fn frees_with_nobody_starved_leave_the_space_signal_alone() {
    let (arena, _) = arena(4 * PAGE_BYTES, &[ChunkClass::ReadWrite], 1);
    let start = arena.space_mark();
    for _ in 0..3 {
        let page = arena
            .allocate(ChunkClass::ReadWrite, pages(2))
            .expect("pages");
        drop(page);
    }
    assert_eq!(
        arena.space_mark(),
        start,
        "a free raised an unwanted signal"
    );
    assert!(!arena.short_of_space());

    let held: Vec<_> = (0..2)
        .map(|_| {
            arena
                .allocate(ChunkClass::ReadWrite, pages(2))
                .expect("pages")
        })
        .collect();
    assert!(arena.allocate(ChunkClass::ReadWrite, pages(1)).is_err());
    let mark = arena.want_space();
    assert!(arena.short_of_space());
    let mut held = held.into_iter();
    drop(held.next());
    let after_first = arena.space_mark();
    assert_eq!(
        after_first.get(),
        mark.get() + 1,
        "the first free of an episode signals exactly once"
    );
    assert!(!arena.short_of_space());
    drop(held.next());
    assert_eq!(arena.space_mark(), after_first, "the episode was over");
}

#[test]
fn no_allocator_stays_parked_while_the_arena_has_a_free_page() {
    let waiters_count = if cfg!(miri) { 3 } else { 6 };
    let freers_count = if cfg!(miri) { 1 } else { 2 };
    let rounds = if cfg!(miri) { 10 } else { 3000 };
    let (arena, _) = arena(4 * PAGE_BYTES, &[ChunkClass::ReadWrite], waiters_count);
    let parked = Arc::new(AtomicUsize::new(0));
    let finished = Arc::new(AtomicUsize::new(0));

    let (senders, receivers): (Vec<_>, Vec<_>) = (0..freers_count)
        .map(|_| mpsc::channel::<ArenaBuffer>())
        .unzip();
    let freers: Vec<_> = receivers
        .into_iter()
        .map(|receiver| thread::spawn(move || receiver.into_iter().for_each(drop)))
        .collect();
    let waiters: Vec<_> = (0..waiters_count)
        .map(|me| {
            let (arena, parked, finished) = (arena.clone(), parked.clone(), finished.clone());
            let to_free = senders[me % freers_count].clone();
            thread::spawn(move || {
                test_processor_identity::set(ProcessorId::new(me as u16));
                for _ in 0..rounds {
                    let page = allocate_waiting(&arena, &parked, || {});
                    to_free.send(page).expect("the freer is alive");
                }
                finished.fetch_add(1, Ordering::SeqCst);
            })
        })
        .collect();
    drop(senders);

    let deadline = std::time::Instant::now() + LOST_WAKE_TIMEOUT;
    while finished.load(Ordering::SeqCst) < waiters_count && std::time::Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    let stats = arena.stats();
    assert_eq!(
        finished.load(Ordering::SeqCst),
        waiters_count,
        "{} allocators are parked while {} of {} pages are free: a wake was lost",
        parked.load(Ordering::SeqCst),
        stats.pages - stats.pages_in_use,
        stats.pages
    );
    for waiter in waiters {
        waiter.join().expect("a waiter finished");
    }
    for freer in freers {
        freer.join().expect("a freer finished");
    }
    assert_eq!(arena.stats().pages_in_use, 0);
}

#[test]
fn dropping_an_idle_arena_gives_every_chunk_back() {
    let chunks = if cfg!(miri) { 10 } else { 20 };
    let (arena, source) = arena(4 * PAGE_BYTES, &vec![ChunkClass::Read; chunks], 1);
    assert_eq!(
        arena.stats().chunks,
        chunks,
        "the chunk table grew past a segment"
    );
    let page = arena.allocate(ChunkClass::Read, pages(2)).expect("a page");
    drop(page);
    drop(arena);
    assert_eq!(source.lends(), chunks);
    assert_eq!(source.returns(), chunks);
}

fn elastic(chunk_bytes: usize, capacity: usize, processors: usize) -> ElasticArena {
    empty_arena(
        chunk_bytes,
        capacity,
        Elastic::new(Arc::new(GrowthDemand::new())),
        processors,
    )
}

type ElasticArena = (Arc<TestArena<Elastic>>, TestSource);

#[test]
fn growth_maps_a_chunk_before_it_can_be_allocated() {
    let (arena, source) = elastic(4 * PAGE_BYTES, 4, 1);
    assert_eq!(arena.stats().chunks, 0, "an elastic arena starts empty");
    let buffer = arena
        .allocate(ChunkClass::ReadWrite, pages(1))
        .expect("the allocation grows the arena");
    let start = source.chunk_start(0);
    assert_eq!(source.log(), [Event::Lend(start), Event::Map(start)]);
    assert_eq!(buffer.as_ptr().addr(), start);
    assert_eq!(buffer.device_address().get(), device_of(start));
    assert_eq!(
        arena.device_range(buffer.as_ref()),
        Ok(buffer.device_address())
    );
    assert_eq!(
        arena.stats().chunks_by_class,
        [0, 0, 1],
        "a read-write allocation grows a read-write chunk"
    );
    assert_eq!(arena.stats().grown, 1);
    let accesses = arena.domain.accesses.lock().expect("accesses").clone();
    assert_eq!(accesses, [DmaAccess::READ | DmaAccess::WRITE]);
}

#[test]
fn retirement_unmaps_after_the_map_entry_goes_and_before_the_chunk_goes_back() {
    let (arena, source) = elastic(4 * PAGE_BYTES, 4, 1);
    let buffer = arena
        .allocate(ChunkClass::ReadWrite, pages(1))
        .expect("the allocation grows the arena");
    let start = source.chunk_start(0);
    let start_ptr = source.chunk_ptr(0).as_ptr();
    assert!(arena.device_range(buffer.as_ref()).is_ok());
    assert_eq!(
        block_on(arena.retire_empty(0)),
        0,
        "a chunk with a page in use stays"
    );
    drop(buffer);

    assert_eq!(block_on(arena.retire_empty(0)), 1);
    assert_eq!(
        source.log(),
        [
            Event::Lend(start),
            Event::Map(start),
            Event::Unmap(start),
            Event::TakeBack(start)
        ]
    );
    // SAFETY: `buffer` was dropped and the chunk was retired; `source`'s
    // backing allocation stays live and zeroed for the test.
    let first_byte = unsafe { core::slice::from_raw_parts(start_ptr, 1) };
    assert!(matches!(
        arena.device_range(first_byte),
        Err(DmaError::Unreachable { .. })
    ));
    let stats = arena.stats();
    assert_eq!((stats.chunks, stats.grown, stats.returned), (0, 1, 1));
    assert!(!source.is_lent(start));
}

#[test]
fn an_allocation_racing_a_retirement_never_gets_a_page_of_a_returned_chunk() {
    let allocators = if cfg!(miri) { 2 } else { 4 };
    let target_retirements = if cfg!(miri) { 6 } else { 5000 };
    let (arena, source) = elastic(16 * PAGE_BYTES, 4, allocators + 1);
    let stop = AtomicBool::new(false);
    let retirements = AtomicUsize::new(0);
    thread::scope(|scope| {
        for me in 0..allocators {
            let (arena, source, stop) = (&arena, &source, &stop);
            scope.spawn(move || {
                test_processor_identity::set(ProcessorId::new(me as u16));
                let mut done = 0_usize;
                while !stop.load(Ordering::SeqCst) {
                    let buffer = match arena.allocate(ChunkClass::ReadWrite, pages(1)) {
                        Ok(buffer) => buffer,
                        Err(DmaError::Replenishing { .. } | DmaError::Exhausted { .. }) => {
                            thread::yield_now();
                            continue;
                        }
                        Err(other) => panic!("{other}"),
                    };
                    let address = buffer.as_ptr().addr();
                    assert!(
                        source.is_lent(address),
                        "an allocation was served from a chunk already returned"
                    );
                    assert_eq!(
                        arena.device_range(buffer.as_ref()),
                        Ok(buffer.device_address()),
                        "a held page stopped resolving"
                    );
                    thread::yield_now();
                    assert!(
                        source.is_lent(address),
                        "a held page's chunk was returned under it"
                    );
                    drop(buffer);
                    done += 1;
                    if cfg!(miri) {
                        thread::yield_now();
                    } else {
                        thread::sleep(Duration::from_micros(50));
                    }
                }
                assert!(done > 0, "an allocator never got a page");
            });
        }
        scope.spawn(|| {
            test_processor_identity::set(ProcessorId::new(allocators as u16));
            let deadline = std::time::Instant::now() + LOST_WAKE_TIMEOUT;
            while retirements.load(Ordering::Relaxed) < target_retirements
                && std::time::Instant::now() < deadline
            {
                retirements.fetch_add(block_on(arena.retire_empty(0)), Ordering::Relaxed);
                thread::yield_now();
            }
            stop.store(true, Ordering::SeqCst);
        });
    });
    assert!(
        retirements.load(Ordering::Relaxed) >= target_retirements,
        "the retiring thread raced too few allocations to mean anything"
    );
    assert_eq!(arena.stats().pages_in_use, 0);
    block_on(arena.retire_empty(0));
    assert_eq!(arena.stats().chunks, 0);
    assert_eq!(source.lends(), source.returns());
}

#[test]
fn retained_empty_chunks_stay() {
    let (arena, source) = elastic(4 * PAGE_BYTES, 4, 1);
    block_on(arena.reserve(ChunkClass::ReadWrite, 3)).expect("host memory");
    assert_eq!(block_on(arena.retire_empty(1)), 2);
    assert_eq!(arena.stats().chunks, 1);
    assert_eq!(block_on(arena.retire_empty(0)), 1);
    assert_eq!(arena.stats().chunks, 0);
    assert_eq!(source.returns(), 3);
}

#[test]
fn retained_empty_chunks_are_counted_per_class() {
    let (arena, _) = elastic(4 * PAGE_BYTES, 6, 1);
    block_on(arena.reserve(ChunkClass::ReadWrite, 3)).expect("host memory");
    block_on(arena.reserve(ChunkClass::Read, 2)).expect("host memory");
    block_on(arena.reserve(ChunkClass::Resident, 1)).expect("host memory");
    assert_eq!(
        block_on(arena.retire_empty(1)),
        3,
        "two read-write and one read chunk go, one of each stays"
    );
    assert_eq!(arena.stats().chunks_by_class, [1, 1, 1]);
    assert_eq!(
        block_on(arena.retire_empty(0)),
        2,
        "a resident chunk never retires"
    );
    assert_eq!(arena.stats().chunks_by_class, [1, 0, 0]);
}

#[test]
fn a_free_on_another_thread_empties_a_chunk_and_the_next_pass_returns_it() {
    let (arena, source) = elastic(4 * PAGE_BYTES, 4, 1);
    let buffer = arena
        .allocate(ChunkClass::ReadWrite, pages(1))
        .expect("the allocation grows the arena");
    assert_eq!(block_on(arena.retire_empty(0)), 0);
    assert_eq!(arena.stats().noted_empty_chunks, 0);
    thread::spawn(move || drop(buffer))
        .join()
        .expect("the freeing thread finished");
    assert_eq!(
        arena.stats().noted_empty_chunks,
        1,
        "the free that emptied the chunk noted it"
    );
    assert_eq!(block_on(arena.retire_empty(0)), 1);
    assert_eq!(source.returns(), 1);
}

#[test]
fn a_contended_growth_answers_replenishing_and_the_release_wakes_the_waiter() {
    let (arena, _) = elastic(4 * PAGE_BYTES, 2, 1);
    let mut grow = arena.try_grow().expect("nobody holds the lock");
    assert_eq!(
        arena.allocate(ChunkClass::ReadWrite, pages(1)).unwrap_err(),
        DmaError::Replenishing { bytes: PAGE_BYTES },
        "a dry class whose growth is held answers Replenishing"
    );

    let (parking, parked_signal) = mpsc::channel();
    let (done, finished) = mpsc::channel();
    let waiter = {
        let arena = arena.clone();
        thread::spawn(move || {
            test_processor_identity::set(ProcessorId::new(0));
            let parked = AtomicUsize::new(0);
            let page = allocate_waiting(&arena, &parked, || {
                parking.send(()).expect("the test is listening");
            });
            done.send(()).expect("the test is listening");
            drop(page);
        })
    };
    parked_signal
        .recv_timeout(LOST_WAKE_TIMEOUT)
        .expect("the allocator was told to wait for the growth");
    assert!(
        finished.recv_timeout(Duration::from_millis(50)).is_err(),
        "the allocator found a page before the growth published one"
    );

    arena
        .grow_one(&mut grow, ChunkClass::ReadWrite)
        .unwrap_or_else(|_| panic!("the source has a chunk"));
    drop(grow);
    finished
        .recv_timeout(LOST_WAKE_TIMEOUT)
        .expect("the release of `grow` did not wake the parked allocator");
    waiter.join().expect("the waiter finished");
}

#[test]
fn a_refused_growth_wakes_replenishing_waiters_who_then_learn_exhausted() {
    let (arena, source) = elastic(4 * PAGE_BYTES, 1, 1);
    let taken = source.lend(4 * PAGE_BYTES).expect("the one chunk");
    let mut grow = arena.try_grow().expect("nobody holds the lock");

    let (parking, parked_signal) = mpsc::channel();
    let (done, finished) = mpsc::channel();
    let waiter = {
        let arena = arena.clone();
        thread::spawn(move || {
            test_processor_identity::set(ProcessorId::new(0));
            let ask = || arena.allocate(ChunkClass::ReadWrite, pages(1)).map(drop);
            assert_eq!(ask(), Err(DmaError::Replenishing { bytes: PAGE_BYTES }));
            let mark = arena.want_space();
            assert_eq!(ask(), Err(DmaError::Replenishing { bytes: PAGE_BYTES }));
            parking.send(()).expect("the test is listening");
            block_on(arena.space_changed(mark));
            done.send(ask()).expect("the test is listening");
        })
    };
    parked_signal
        .recv_timeout(LOST_WAKE_TIMEOUT)
        .expect("the allocator was told to wait for the growth");

    assert!(matches!(
        arena.grow_one(&mut grow, ChunkClass::ReadWrite),
        Err(GrowError::Refused)
    ));
    drop(grow);
    assert_eq!(
        finished
            .recv_timeout(LOST_WAKE_TIMEOUT)
            .expect("a refused growth did not wake the parked allocator"),
        Err(DmaError::Exhausted { bytes: PAGE_BYTES }),
        "once the lock is free the refusal is the allocation's own"
    );
    waiter.join().expect("the waiter finished");
    source.take_back(taken);
}

#[test]
fn a_reused_header_serves_only_its_new_class() {
    let (arena, _) = elastic(4 * PAGE_BYTES, 4, 1);
    block_on(arena.reserve(ChunkClass::ReadWrite, 1)).expect("host memory");
    assert_eq!(block_on(arena.retire_empty(0)), 1);
    block_on(arena.reserve(ChunkClass::Read, 1)).expect("host memory");
    assert_eq!(
        arena.counters.slots.load(Ordering::Relaxed),
        1,
        "the retired header was reused, not a new slot"
    );
    assert_eq!(arena.stats().chunks_by_class, [0, 1, 0]);

    let (read_start, read_end) = chunk_range(&arena, 0);
    let page = arena
        .allocate(ChunkClass::ReadWrite, pages(1))
        .expect("the arena grows a read-write chunk");
    assert!(
        !(read_start..read_end).contains(&page.as_ptr().addr()),
        "a read-write page came out of the chunk that reused a read-write header"
    );
    assert_eq!(arena.stats().chunks_by_class, [0, 1, 1]);
}

#[test]
fn dropping_an_arena_gives_back_only_its_live_chunks() {
    let (arena, source) = elastic(4 * PAGE_BYTES, 4, 1);
    block_on(arena.reserve(ChunkClass::ReadWrite, 3)).expect("host memory");
    assert_eq!(block_on(arena.retire_empty(2)), 1);
    assert_eq!((source.lends(), source.returns()), (3, 1));
    drop(arena);
    assert_eq!(
        source.returns(),
        3,
        "the arena gave back exactly lent minus returned"
    );
}

#[test]
fn a_fixed_arena_never_lends_for_a_request_class() {
    let (arena, source) = empty_arena(4 * PAGE_BYTES, 4, Fixed, 1);
    block_on(arena.reserve(ChunkClass::ReadWrite, 1)).expect("host memory");
    let held: Vec<_> = (0..4)
        .map(|_| {
            arena
                .allocate(ChunkClass::ReadWrite, pages(1))
                .expect("a page of the reserved chunk")
        })
        .collect();
    let lends = source.lends();
    assert_eq!(
        arena.allocate(ChunkClass::ReadWrite, pages(1)).unwrap_err(),
        DmaError::Exhausted { bytes: PAGE_BYTES }
    );
    assert_eq!(source.lends(), lends, "a refusal lent nothing");

    let resident = arena
        .allocate(ChunkClass::Resident, pages(1))
        .expect("a resident allocation still grows");
    assert_eq!(source.lends(), lends + 1);
    assert_eq!(arena.stats().chunks_by_class, [1, 0, 1]);
    drop((held, resident));
}

#[test]
fn a_refused_allocator_is_not_woken_by_its_own_attempt() {
    let (arena, source) = elastic(4 * PAGE_BYTES, 1, 1);
    let _taken = source.lend(4 * PAGE_BYTES).expect("the one chunk");
    let refused = DmaError::Exhausted { bytes: PAGE_BYTES };
    assert_eq!(
        arena.allocate(ChunkClass::ReadWrite, pages(1)).unwrap_err(),
        refused
    );
    let mark = arena.want_space();
    assert_eq!(
        arena.allocate(ChunkClass::ReadWrite, pages(1)).unwrap_err(),
        refused
    );
    assert_eq!(
        arena.space_mark(),
        mark,
        "the second attempt raised the signal its caller parks on"
    );
    assert!(arena.short_of_space(), "the arena is still armed");
}

type SharedArenas = DmaArenas<TestSource, TestDomain<Elastic>>;

/// Two elastic arenas of one source of `capacity` chunks.
fn shared(
    chunk_bytes: usize,
    capacity: usize,
    processors: usize,
) -> (Arc<SharedArenas>, [Arc<TestArena<Elastic>>; 2], TestSource) {
    let source = TestSource::new(chunk_bytes, capacity);
    let mut arenas = DmaArenas::new(source.clone());
    let domain = || TestDomain {
        source: source.clone(),
        arena: Weak::new(),
        accesses: StdMutex::new(Vec::new()),
    };
    let first = arenas.arena(domain(), chunk_bytes, processors);
    let second = arenas.arena(domain(), chunk_bytes, processors);
    (Arc::new(arenas), [first, second], source)
}

#[test]
fn a_refused_growth_retries_when_the_source_takes_a_chunk_back() {
    let (arenas, [x, y], source) = shared(4 * PAGE_BYTES, 2, 2);
    let held: Vec<_> = (0..8)
        .map(|_| {
            x.allocate(ChunkClass::ReadWrite, pages(1))
                .expect("a page of X")
        })
        .collect();
    assert_eq!(source.lends(), 2);

    let before = arenas.demand_mark();
    assert_eq!(
        y.allocate(ChunkClass::ReadWrite, pages(1)).unwrap_err(),
        DmaError::Exhausted { bytes: PAGE_BYTES }
    );
    assert_ne!(arenas.demand_mark(), before, "the refusal raised the kick");
    assert_eq!(
        y.refused.load(Ordering::Acquire),
        1 << ChunkClass::ReadWrite.index()
    );

    let (parking, parked_signal) = mpsc::channel();
    let (maintaining, maintenance_parked) = mpsc::channel();
    let (done, finished) = mpsc::channel();
    let waiter = {
        let y = y.clone();
        thread::spawn(move || {
            test_processor_identity::set(ProcessorId::new(1));
            let parked = AtomicUsize::new(0);
            let page = allocate_waiting(&y, &parked, || {
                parking.send(()).expect("the test is listening");
            });
            done.send(()).expect("the test is listening");
            drop(page);
        })
    };
    parked_signal
        .recv_timeout(LOST_WAKE_TIMEOUT)
        .expect("Y's allocator was refused at a dry source");

    let maintenance = {
        let (arenas, source) = (arenas.clone(), source.clone());
        thread::spawn(move || {
            test_processor_identity::set(ProcessorId::new(0));
            let mark = block_on(arenas.grow_refused())
                .expect("Y's lend stays refused while X holds the source");
            maintaining.send(()).expect("the test is listening");
            block_on(source.chunk_returned(mark));
            assert!(
                block_on(arenas.grow_refused()).is_none(),
                "the retry after a chunk came back grew Y"
            );
        })
    };
    maintenance_parked
        .recv_timeout(LOST_WAKE_TIMEOUT)
        .expect("the maintenance pass retried and learned the lend stayed refused");
    assert!(
        finished.recv_timeout(Duration::from_millis(50)).is_err(),
        "Y's allocator found a page while the source was dry"
    );

    drop(held);
    assert_eq!(block_on(x.retire_empty(0)), 2);
    finished
        .recv_timeout(LOST_WAKE_TIMEOUT)
        .expect("a chunk that came back did not reach the refused allocator");
    waiter.join().expect("the waiter finished");
    maintenance.join().expect("the maintenance pass finished");
    assert_eq!(y.stats().chunks_by_class, [0, 0, 1]);
}

#[test]
fn no_allocator_stays_parked_while_the_arena_or_the_source_has_room() {
    let waiters_count = if cfg!(miri) { 2 } else { 6 };
    let freers_count = if cfg!(miri) { 1 } else { 2 };
    let rounds = if cfg!(miri) { 8 } else { 1500 };
    let (arenas, arena, source) = shared(4 * PAGE_BYTES, 3, waiters_count + 1);
    let parked = Arc::new(AtomicUsize::new(0));
    let finished = Arc::new(AtomicUsize::new(0));

    let (senders, receivers): (Vec<_>, Vec<_>) = (0..freers_count)
        .map(|_| mpsc::channel::<ArenaBuffer>())
        .unzip();
    let freers: Vec<_> = receivers
        .into_iter()
        .map(|receiver| thread::spawn(move || receiver.into_iter().for_each(drop)))
        .collect();
    let waiters: Vec<_> = (0..waiters_count)
        .map(|me| {
            let (arena, parked, finished) =
                (arena[me % 2].clone(), parked.clone(), finished.clone());
            let to_free = senders[me % freers_count].clone();
            thread::spawn(move || {
                test_processor_identity::set(ProcessorId::new(me as u16));
                for _ in 0..rounds {
                    let page = allocate_waiting(&arena, &parked, || {});
                    to_free.send(page).expect("the freer is alive");
                }
                finished.fetch_add(1, Ordering::SeqCst);
            })
        })
        .collect();
    drop(senders);
    let maintenance = {
        let (arenas, finished) = (arenas.clone(), finished.clone());
        thread::spawn(move || {
            test_processor_identity::set(ProcessorId::new(waiters_count as u16));
            while finished.load(Ordering::SeqCst) < waiters_count {
                block_on(arenas.grow_refused());
                block_on(arenas.retire_empty(0));
                thread::yield_now();
            }
        })
    };

    let deadline = std::time::Instant::now() + LOST_WAKE_TIMEOUT;
    while finished.load(Ordering::SeqCst) < waiters_count && std::time::Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        finished.load(Ordering::SeqCst),
        waiters_count,
        "{} allocators are parked with {} of {} chunks lent: a wake was lost",
        parked.load(Ordering::SeqCst),
        source.lends() - source.returns(),
        3
    );
    for waiter in waiters {
        waiter.join().expect("a waiter finished");
    }
    maintenance.join().expect("the maintenance loop finished");
    for freer in freers {
        freer.join().expect("a freer finished");
    }
    for arena in &arena {
        assert_eq!(arena.stats().pages_in_use, 0);
    }
    block_on(arenas.retire_empty(0));
    assert_eq!(source.lends(), source.returns());
}

fn fragment_layout(bytes: usize, align: usize) -> Layout {
    Layout::from_size_align(bytes, align).expect("layout")
}

/// The fragment row of `processor` for `class`, decoded.
fn row_of<S: ChunkSource, D: ChunkDomain, G: ChunkGrowth>(
    arena: &DmaArena<S, D, G>,
    processor: usize,
    class: ChunkClass,
) -> Option<RunRow> {
    let index = class.fragment_index().expect("a request class");
    RunRow::unpack(arena.frags[processor][index].row.load(Ordering::SeqCst))
}

/// The count of the run `run` of the chunk in `slot`.
fn run_count<S: ChunkSource, D: ChunkDomain, G: ChunkGrowth>(
    arena: &DmaArena<S, D, G>,
    slot: usize,
    run: usize,
) -> u32 {
    arena.chunk(slot).fragment_refs[run].load(Ordering::SeqCst)
}

#[test]
fn a_row_packs_every_field_at_its_widest() {
    let widest = RunRow {
        slot: MAX_CHUNKS - 1,
        run: MAX_RUNS_PER_CHUNK - 1,
        offset: FRAGMENT_RUN_BYTES,
        held: BIAS,
    };
    assert_eq!(RunRow::unpack(widest.pack()), Some(widest));
    let narrowest = RunRow {
        slot: 0,
        run: 0,
        offset: 0,
        held: 1,
    };
    assert_eq!(RunRow::unpack(narrowest.pack()), Some(narrowest));
    assert_eq!(RunRow::unpack(RunRow::EMPTY), None);
    assert_eq!(HELD_BITS + OFFSET_BITS + RUN_BITS + SLOT_BITS, u64::BITS);
}

#[test]
fn fragments_share_a_run() {
    let (arena, _) = arena(16 * PAGE_BYTES, &[ChunkClass::ReadWrite], 1);
    let layout = fragment_layout(100, 64);
    let first = arena
        .allocate(ChunkClass::ReadWrite, layout)
        .expect("a fragment");
    let second = arena
        .allocate(ChunkClass::ReadWrite, layout)
        .expect("another fragment");

    let (a, b) = (first.as_ptr().addr(), second.as_ptr().addr());
    assert_eq!((a % 64, b % 64), (0, 0), "a fragment is aligned as asked");
    assert!(a + 100 <= b || b + 100 <= a, "the fragments overlap");
    let (base, _) = chunk_range(&arena, 0);
    for start in [a, b] {
        assert!(
            (base..base + FRAGMENT_RUN_BYTES).contains(&start),
            "{start:#x} is outside the first run"
        );
    }
    assert_eq!(first.len(), 100);
    assert_eq!(
        arena.device_range(first.as_ref()),
        Ok(first.device_address())
    );
    assert_eq!(arena.stats().pages_in_use, FRAGMENT_RUN_PAGES);
    assert_eq!(bitmap_pages_in_use(&arena), FRAGMENT_RUN_PAGES);
    assert_eq!(
        run_count(&arena, 0, 0),
        BIAS,
        "the row's units and the fragments' make the starting count"
    );
    let row = row_of(&arena, 0, ChunkClass::ReadWrite).expect("the row caches the run");
    assert_eq!(row.held, BIAS - 2, "each fragment spent a unit");
}

#[test]
fn a_run_is_freed_when_its_last_fragment_drops_on_another_thread() {
    let (arena, _) = elastic(16 * PAGE_BYTES, 2, 1);
    let layout = fragment_layout(3000, 1);
    let mut old: Vec<_> = (0..10)
        .map(|_| {
            arena
                .allocate(ChunkClass::ReadWrite, layout)
                .expect("a fragment")
        })
        .collect();
    assert_eq!(arena.stats().pages_in_use, FRAGMENT_RUN_PAGES);

    let eleventh = arena
        .allocate(ChunkClass::ReadWrite, layout)
        .expect("a fragment of a new run");
    assert_eq!(arena.stats().pages_in_use, 2 * FRAGMENT_RUN_PAGES);
    assert_eq!(run_count(&arena, 0, 0), 10, "only the fragments' units");
    drop(eleventh);
    block_on(arena.retire_empty(1));
    assert_eq!(
        arena.stats().pages_in_use,
        FRAGMENT_RUN_PAGES,
        "the idle run went with its row"
    );

    let last = old.pop().expect("ten fragments");
    thread::spawn(move || drop(old))
        .join()
        .expect("the drop finished");
    assert_eq!(
        arena.stats().pages_in_use,
        FRAGMENT_RUN_PAGES,
        "a run with a fragment left is not freed"
    );
    thread::spawn(move || drop(last))
        .join()
        .expect("the drop finished");
    assert_eq!(arena.stats().pages_in_use, 0);
    assert_eq!(bitmap_pages_in_use(&arena), 0);
    assert_eq!(run_count(&arena, 0, 0), 0);
}

#[test]
fn a_page_or_more_bypasses_the_cache() {
    let (arena, _) = elastic(16 * PAGE_BYTES, 2, 1);
    let page = arena
        .allocate(ChunkClass::ReadWrite, fragment_layout(PAGE_BYTES, 1))
        .expect("a page");
    let more = arena
        .allocate(ChunkClass::ReadWrite, fragment_layout(5000, 1))
        .expect("two pages");
    let aligned = arena
        .allocate(ChunkClass::ReadWrite, fragment_layout(100, 2 * PAGE_BYTES))
        .expect("a page aligned past one");
    assert_eq!(row_of(&arena, 0, ChunkClass::ReadWrite), None);
    assert_eq!(arena.stats().pages_in_use, 4);
    assert!((0..2).all(|run| run_count(&arena, 0, run) == 0));
    assert_eq!(aligned.as_ptr().addr() % (2 * PAGE_BYTES), 0);

    let resident = arena
        .allocate(ChunkClass::Resident, fragment_layout(100, 1))
        .expect("a resident page");
    assert_eq!(arena.stats().pages_in_use, 5);
    assert_eq!(row_of(&arena, 0, ChunkClass::Read), None);

    let fragment = arena
        .allocate(ChunkClass::ReadWrite, fragment_layout(PAGE_BYTES - 1, 1))
        .expect("a fragment");
    let row = row_of(&arena, 0, ChunkClass::ReadWrite).expect("the row caches a run");
    assert_eq!(row.offset, PAGE_BYTES - 1);
    drop((page, more, aligned, resident, fragment));
}

#[test]
fn an_allocation_under_a_page_takes_a_page_when_no_run_is_free() {
    let (arena, _) = arena(16 * PAGE_BYTES, &[ChunkClass::ReadWrite], 1);
    let (base, _) = chunk_range(&arena, 0);
    let first_run = arena
        .allocate(ChunkClass::ReadWrite, pages(FRAGMENT_RUN_PAGES))
        .expect("the first run's pages");
    let in_second_run = arena
        .allocate(ChunkClass::ReadWrite, pages(1))
        .expect("a page");
    assert_eq!(
        in_second_run.as_ptr().addr(),
        base + FRAGMENT_RUN_BYTES,
        "the page is in the second run, so neither run is free whole"
    );

    let small = arena
        .allocate(ChunkClass::ReadWrite, fragment_layout(100, 1))
        .expect("a page serves an allocation no run is free for");
    assert_eq!(small.len(), 100);
    assert_eq!(small.as_ptr().addr() % PAGE_BYTES, 0);
    assert!(small.as_ref().iter().all(|&byte| byte == 0));
    assert_eq!(row_of(&arena, 0, ChunkClass::ReadWrite), None);
    assert_eq!(arena.stats().pages_in_use, FRAGMENT_RUN_PAGES + 2);
    assert!((0..2).all(|run| run_count(&arena, 0, run) == 0));

    drop((small, in_second_run));
    assert_eq!(arena.stats().pages_in_use, FRAGMENT_RUN_PAGES);
    let fragment = arena
        .allocate(ChunkClass::ReadWrite, fragment_layout(100, 1))
        .expect("a fragment");
    let row = row_of(&arena, 0, ChunkClass::ReadWrite).expect("the row caches the run");
    assert_eq!(row.run, 1);
    assert_eq!(arena.stats().pages_in_use, 2 * FRAGMENT_RUN_PAGES);
    drop((first_run, fragment));
}

#[test]
fn an_idle_cached_run_does_not_pin_its_chunk() {
    let (arena, source) = elastic(16 * PAGE_BYTES, 2, 1);
    let fragment = arena
        .allocate(ChunkClass::ReadWrite, fragment_layout(100, 1))
        .expect("a fragment");
    assert_eq!(
        block_on(arena.retire_empty(0)),
        0,
        "a chunk with a live fragment stays"
    );
    assert!(
        row_of(&arena, 0, ChunkClass::ReadWrite).is_some(),
        "a run with a fragment outstanding is not idle"
    );

    drop(fragment);
    assert_eq!(
        arena.stats().pages_in_use,
        FRAGMENT_RUN_PAGES,
        "the row still caches the run"
    );
    assert_eq!(block_on(arena.retire_empty(0)), 1);
    assert_eq!(row_of(&arena, 0, ChunkClass::ReadWrite), None);
    assert_eq!(arena.stats().chunks, 0);
    assert_eq!(source.returns(), 1);
}

#[test]
fn fragments_carved_and_freed_on_other_threads_while_rows_detach_leave_every_count_exact() {
    let threads = if cfg!(miri) { 2 } else { 4 };
    let rounds = if cfg!(miri) { 16 } else { 4000 };
    const ALIGNS: [usize; 4] = [1, 8, 64, 512];
    let (arena, source) = elastic(32 * PAGE_BYTES, 8, threads + 1);

    let (senders, receivers): (Vec<_>, Vec<_>) = (0..threads)
        .map(|_| mpsc::channel::<(ArenaBuffer, u8)>())
        .unzip();
    let all_sent = AtomicUsize::new(0);
    thread::scope(|scope| {
        for (me, receiver) in receivers.into_iter().enumerate() {
            let (arena, all_sent) = (&arena, &all_sent);
            let next = senders[(me + 1) % threads].clone();
            scope.spawn(move || {
                test_processor_identity::set(ProcessorId::new(me as u16));
                let check = |(buffer, tag): (ArenaBuffer, u8)| {
                    assert!(
                        buffer.as_ref().iter().all(|&byte| byte == tag),
                        "a fragment's bytes were written by someone else"
                    );
                };
                let mut random = (me as u64 + 1).wrapping_mul(NOISE_MULTIPLIER);
                let mut sent = 0;
                while sent < rounds {
                    for received in receiver.try_iter() {
                        check(received);
                    }
                    random ^= random << 13;
                    random ^= random >> 7;
                    random ^= random << 17;
                    let bytes = 1 + (random >> 8) as usize % 3000;
                    let align = ALIGNS[(random >> 32) as usize % ALIGNS.len()];
                    let layout = fragment_layout(bytes, align);
                    match arena.allocate(ChunkClass::ReadWrite, layout) {
                        Ok(mut buffer) => {
                            assert_eq!(buffer.as_ptr().addr() % align, 0);
                            assert!(
                                buffer.as_ref().iter().all(|&byte| byte == 0),
                                "a fragment came back dirty"
                            );
                            let tag = 1 + (sent % 250) as u8;
                            buffer.as_mut().fill(tag);
                            if random.is_multiple_of(8) {
                                thread::yield_now();
                            }
                            next.send((buffer, tag)).expect("the receiver is alive");
                            sent += 1;
                        }
                        Err(DmaError::Exhausted { .. } | DmaError::Replenishing { .. }) => {
                            thread::yield_now();
                        }
                        Err(other) => panic!("{other}"),
                    }
                }
                all_sent.fetch_add(1, Ordering::AcqRel);
                while all_sent.load(Ordering::Acquire) < threads {
                    for received in receiver.try_iter() {
                        check(received);
                    }
                    thread::yield_now();
                }
                for received in receiver.try_iter() {
                    check(received);
                }
            });
        }
        scope.spawn(|| {
            test_processor_identity::set(ProcessorId::new(threads as u16));
            while all_sent.load(Ordering::Acquire) < threads {
                block_on(arena.retire_empty(0));
                thread::yield_now();
            }
        });
    });
    drop(senders);

    block_on(arena.retire_empty(0));
    let stats = arena.stats();
    assert_eq!(stats.pages_in_use, 0);
    assert_eq!(
        bitmap_pages_in_use(&arena),
        0,
        "a run was freed twice or never"
    );
    assert_eq!(stats.chunks, 0, "a cached run still pins a chunk");
    for slot in 0..arena.counters.slots.load(Ordering::Acquire) {
        for run in 0..arena.chunk(slot).fragment_refs.len() {
            assert_eq!(run_count(&arena, slot, run), 0, "slot {slot} run {run}");
        }
    }
    for processor in 0..=threads {
        assert_eq!(row_of(&arena, processor, ChunkClass::ReadWrite), None);
    }
    assert_eq!(source.lends(), source.returns());
}

#[test]
fn a_fragment_after_its_run_was_reused_reads_zero() {
    let (arena, source) = elastic(16 * PAGE_BYTES, 2, 1);
    let mut first = arena
        .allocate(ChunkClass::ReadWrite, fragment_layout(100, 1))
        .expect("a fragment");
    let base_ptr = source.chunk_ptr(0).as_ptr();
    first.as_mut().fill(0xaa);
    let address = first.as_ptr().addr();
    drop(first);
    assert_eq!(block_on(arena.retire_empty(1)), 0);
    assert_eq!(arena.stats().pages_in_use, 0);
    // The device wrote the whole run after the free.
    // SAFETY: `source`'s backing allocation outlives the arena, and no buffer
    // of the arena covers the run right now.
    unsafe { base_ptr.write_bytes(0xaa, FRAGMENT_RUN_BYTES) };

    let again = arena
        .allocate(ChunkClass::ReadWrite, fragment_layout(100, 1))
        .expect("a fragment of the reused run");
    assert_eq!(again.as_ptr().addr(), address, "the run was reused");
    assert!(again.as_ref().iter().all(|&byte| byte == 0));
    drop(again);

    assert_eq!(block_on(arena.retire_empty(1)), 0);
    // SAFETY: as above.
    unsafe { base_ptr.write_bytes(0xaa, FRAGMENT_RUN_BYTES) };
    let overwritten = arena
        .allocate_overwritten(ChunkClass::ReadWrite, fragment_layout(100, 1))
        .expect("a fragment of the reused run");
    assert!(
        overwritten.as_ref().iter().all(|&byte| byte == 0xaa),
        "an overwritten fragment is not zeroed"
    );
}

#[test]
fn dropping_an_arena_gives_back_the_run_its_row_caches() {
    let (arena, source) = arena(4 * PAGE_BYTES, &[ChunkClass::Read], 1);
    let fragment = arena
        .allocate(ChunkClass::Read, fragment_layout(1, 1))
        .expect("a fragment");
    drop(fragment);
    assert_eq!(arena.stats().pages_in_use, 4, "the run is the whole chunk");
    drop(arena);
    assert_eq!(source.returns(), 1);
}

#[test]
#[should_panic(expected = "dropped with 4 live pages in 1 of its 1 chunks")]
#[cfg_attr(
    miri,
    ignore = "intentionally leaks arena metadata on panic with live buffers"
)]
fn dropping_an_arena_with_a_live_fragment_panics() {
    let (arena, _) = arena(4 * PAGE_BYTES, &[ChunkClass::Read], 1);
    let _fragment = arena
        .allocate(ChunkClass::Read, fragment_layout(1, 1))
        .expect("a fragment");
    drop(arena);
}

#[test]
fn moving_arena_after_reserve_preserves_waiter_and_empty_word_provenance() {
    let source = TestSource::new(4 * PAGE_BYTES, 2);
    let arena = DmaArena::new(
        source.clone(),
        TestDomain::<Elastic> {
            source: source.clone(),
            arena: Weak::new(),
            accesses: StdMutex::new(Vec::new()),
        },
        Elastic::new(Arc::new(GrowthDemand::new())),
        4 * PAGE_BYTES,
        1,
    );
    block_on(arena.reserve(ChunkClass::ReadWrite, 1)).expect("reserve");
    // Move `arena` by value after segments and chunks have stored raw pointers
    // to `waiters` and `empty_word`: Stacked Borrows would flag a `Box` retag.
    let moved = Box::new(arena);
    let page = moved
        .allocate(ChunkClass::ReadWrite, pages(1))
        .expect("page");
    let mark = moved.want_space();
    drop(page);
    assert_ne!(moved.space_mark(), mark);
    assert_eq!(block_on(moved.retire_empty(0)), 1);
    drop(moved);
    assert_eq!(source.returns(), 1);
}

#[test]
fn concurrent_fragment_carves_on_same_processor_preserve_counts() {
    let threads = if cfg!(miri) { 2 } else { 4 };
    let rounds = if cfg!(miri) { 12 } else { 400 };
    let (arena, source) = elastic(16 * PAGE_BYTES, 4, 1);
    thread::scope(|scope| {
        for _ in 0..threads {
            let arena = &arena;
            scope.spawn(move || {
                // Intentionally share ProcessorId(0) across threads to
                // exercise concurrent replacement of the same `FragmentCache`.
                test_processor_identity::set(ProcessorId::new(0));
                for _ in 0..rounds {
                    match arena.allocate(ChunkClass::ReadWrite, fragment_layout(3000, 64)) {
                        Ok(mut buf) => {
                            buf.as_mut().fill(0x5a);
                            drop(buf);
                        }
                        Err(DmaError::Exhausted { .. } | DmaError::Replenishing { .. }) => {
                            thread::yield_now();
                        }
                        Err(other) => panic!("{other}"),
                    }
                }
            });
        }
    });
    block_on(arena.retire_empty(0));
    assert_eq!(arena.stats().pages_in_use, 0);
    assert_eq!(bitmap_pages_in_use(&arena), 0);
    assert_eq!(arena.stats().chunks, 0);
    assert_eq!(source.lends(), source.returns());
}

#[test]
fn fragmented_chunk_waiter_does_not_self_wake_and_wakes_on_free() {
    let (arena, _) = arena(4 * PAGE_BYTES, &[ChunkClass::ReadWrite], 1);
    let p0 = arena
        .allocate(ChunkClass::ReadWrite, pages(1))
        .expect("page 0");
    let _p1 = arena
        .allocate(ChunkClass::ReadWrite, pages(1))
        .expect("page 1");
    let p2 = arena
        .allocate(ChunkClass::ReadWrite, pages(1))
        .expect("page 2");
    let _p3 = arena
        .allocate(ChunkClass::ReadWrite, pages(1))
        .expect("page 3");
    // Drop pages 0 and 2: 2 free pages remain, but no 2-page contiguous run.
    drop((p0, p2));

    assert_eq!(
        arena.allocate(ChunkClass::ReadWrite, pages(2)).unwrap_err(),
        DmaError::Exhausted {
            bytes: 2 * PAGE_BYTES
        }
    );
    let mark = arena.want_space();
    // Second attempt must not speculatively enter/leave and self-wake.
    assert_eq!(
        arena.allocate(ChunkClass::ReadWrite, pages(2)).unwrap_err(),
        DmaError::Exhausted {
            bytes: 2 * PAGE_BYTES
        }
    );
    assert_eq!(arena.space_mark(), mark);
    assert!(arena.short_of_space());

    // Dropping page 1 creates a contiguous 3-page run and wakes the waiter.
    drop(_p1);
    assert_ne!(arena.space_mark(), mark);
    let run = arena
        .allocate(ChunkClass::ReadWrite, pages(2))
        .expect("contiguous run after neighbor freed");
    drop((run, _p3));
}

#[test]
fn concurrent_buffer_drop_and_arena_drop_drains_finishing_frees() {
    let iters = if cfg!(miri) { 8 } else { 200 };
    for _ in 0..iters {
        let source = TestSource::new(4 * PAGE_BYTES, 1);
        let arena = DmaArena::new(
            source.clone(),
            TestDomain::<Fixed> {
                source: source.clone(),
                arena: Weak::new(),
                accesses: StdMutex::new(Vec::new()),
            },
            Fixed,
            4 * PAGE_BYTES,
            1,
        );
        block_on(arena.reserve(ChunkClass::ReadWrite, 1)).expect("reserve");
        let page = arena
            .allocate(ChunkClass::ReadWrite, pages(1))
            .expect("page");
        // Arm `starved` so `ArenaBuffer::drop` also runs `ProgressSignal::signal`
        // inside `wake_if_starved` after decrementing `count` to zero.
        let _mark = arena.want_space();
        let ready = Arc::new(AtomicBool::new(false));
        let ready_t = ready.clone();
        let dropper = thread::spawn(move || {
            ready_t.store(true, Ordering::Release);
            drop(page);
        });
        while !ready.load(Ordering::Acquire) {
            thread::yield_now();
        }
        // Wait until `count` drops to 0 (possibly while `FINISHING_ONE` is
        // still set!) and immediately drop `arena` concurrently with the
        // finishing path of `ArenaBuffer::drop`.
        while arena.chunk(0).pages_in_use() != 0 {
            thread::yield_now();
        }
        drop(arena);
        dropper.join().expect("dropper finished cleanly");
        assert_eq!(source.returns(), 1);
    }
}
