//! [`SwapSpace`] over a model page-table format.
//!
//! The model is the aarch64 leaf encoding over a vector of atomic words:
//! a present leaf holds a pool frame's address, a swap entry holds its
//! token, and nothing is ever dereferenced except the frames the pool
//! handed out. What is checked is what every backend inherits from the
//! shared core: the order of a swap-out against the shootdown, the life of
//! the frame, the rollback of a refused reinstatement, the orphan queue
//! and the ageing walk.

use alloc::alloc::{Layout, alloc_zeroed};
use alloc::vec;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, Once};

use helios_hal::cpu::ProcessorId;
use helios_hal::pmm::PhysFrame;
use helios_hal::vmm::{
    AddressSpaceError, DetachedPage, PageAge, PageFlags, SwapToken, VirtAddr, VirtRange,
};

use super::{AGE_BATCH_PAGES, SwapLeafFormat, SwapSpace};
use crate::memory::{
    MemoryOwner, ReservationTracker, UserMemoryPool, allocate_user_frame_zeroed_on,
    deallocate_user_frame_on, install_user_memory_pool, user_heap_stats,
};

const PAGE: usize = PhysFrame::SIZE;
/// Where the modelled reservation starts. The model never dereferences a
/// virtual address, only the frames its leaves name.
const BASE: usize = 0x4000_0000;
const MODEL_PAGES: usize = 512;
const POOL_BYTES: usize = 4 * 1024 * 1024;
const OWNER: MemoryOwner = MemoryOwner::new(1);
const RW: PageFlags = PageFlags::READ.union(PageFlags::WRITE);

const VALID: u64 = 1 << 0;
const SWAP_MARKER: u64 = 1 << 1;
const SWAP_TOKEN_SHIFT: u32 = 2;
const ACCESSED: u64 = 1 << 10;
const FRAME_MASK: u64 = 0x0000_ffff_ffff_f000;

fn token(raw: u32) -> SwapToken {
    SwapToken::new(raw).expect("non-zero token")
}

fn page_addr(page: usize) -> VirtAddr {
    VirtAddr::new(BASE + page * PAGE)
}

fn swap_word(token: SwapToken) -> u64 {
    SWAP_MARKER | (u64::from(token.raw()) << SWAP_TOKEN_SHIFT)
}

/// The tests share one process-global pool when run as threads, and read
/// its accounting, so they take turns.
fn serialise() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    static POOL: Once = Once::new();
    let guard = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    POOL.call_once(|| {
        let layout = Layout::from_size_align(POOL_BYTES, PAGE).expect("pool layout");
        // Leaked on purpose: the pool is a `&'static` for the life of the
        // test process.
        // SAFETY: the layout has a non-zero size.
        let base = unsafe { alloc_zeroed(layout) } as usize;
        assert!(base != 0, "pool backing");
        install_user_memory_pool(UserMemoryPool::single_node(1, &[(base, base + POOL_BYTES)]));
    });
    guard
}

fn allocated_bytes() -> usize {
    user_heap_stats().allocated_bytes
}

struct ModelFormat {
    leaves: Vec<AtomicU64>,
    /// Written into the first and last byte of each frame in the detached
    /// run by `detached` (the shootdown) after `detach` replaced the leaf
    /// and before `detached` returns: a store from a processor whose
    /// translation the shootdown retires last.
    late_store: Cell<Option<u8>>,
    /// Frames detached since the last `detached` call, indexed by page
    /// number, so `detached` can apply `late_store` to them.
    pending_frames: RefCell<Vec<(usize, NonNull<u8>)>>,
    detach_failure: Cell<Option<(Option<VirtAddr>, AddressSpaceError)>>,
    attach_failure: Cell<Option<AddressSpaceError>>,
    /// Pool bytes allocated at the moment `detached` returned.
    allocated_at_detach: Cell<usize>,
    attached_flags: Cell<Option<PageFlags>>,
    detached_runs: RefCell<Vec<(usize, usize)>>,
    cleared_runs: RefCell<Vec<(usize, usize)>>,
}

impl ModelFormat {
    fn new() -> Self {
        Self {
            leaves: (0..MODEL_PAGES).map(|_| AtomicU64::new(0)).collect(),
            late_store: Cell::new(None),
            pending_frames: RefCell::new(Vec::new()),
            detach_failure: Cell::new(None),
            attach_failure: Cell::new(None),
            allocated_at_detach: Cell::new(0),
            attached_flags: Cell::new(None),
            detached_runs: RefCell::new(Vec::new()),
            cleared_runs: RefCell::new(Vec::new()),
        }
    }

    fn leaf(&self, page: usize) -> u64 {
        self.leaves[page].load(Ordering::Acquire)
    }

    fn set_leaf(&self, page: usize, word: u64) {
        self.leaves[page].store(word, Ordering::Release);
    }

    fn index(addr: VirtAddr) -> usize {
        (addr.raw() - BASE) / PAGE
    }

    /// Maps `page` to a fresh pool frame filled with `fill`, accessed.
    fn map_frame(&self, page: usize, fill: u8) -> NonNull<u8> {
        let frame = allocate_user_frame_zeroed_on(ProcessorId::new(0)).expect("pool frame");
        // SAFETY: the pool just handed out this whole frame.
        unsafe { core::ptr::write_bytes(frame.as_ptr(), fill, PAGE) };
        self.set_leaf(
            page,
            (frame.as_ptr() as u64 & FRAME_MASK) | VALID | ACCESSED,
        );
        frame
    }

    /// Maps `page` with no frame behind it, for tests that only look at
    /// the flags.
    fn map_flag_only(&self, page: usize) {
        self.set_leaf(page, VALID | ACCESSED);
    }

    fn frame_of(&self, page: usize) -> NonNull<u8> {
        let leaf = self.leaf(page);
        assert!(leaf & VALID != 0, "page {page} is not present");
        NonNull::new((leaf & FRAME_MASK) as *mut u8).expect("a present leaf names a frame")
    }
}

impl SwapLeafFormat for ModelFormat {
    fn swapped_token(&self, addr: VirtAddr) -> Option<SwapToken> {
        let leaf = self.leaf(Self::index(addr));
        if leaf & VALID != 0 || leaf & SWAP_MARKER == 0 {
            return None;
        }
        SwapToken::new((leaf >> SWAP_TOKEN_SHIFT) as u32)
    }

    fn detach(
        &self,
        tracker: &ReservationTracker,
        addr: VirtAddr,
        token: SwapToken,
    ) -> Result<NonNull<u8>, AddressSpaceError> {
        assert_eq!(
            tracker.swap_entry(addr).map(|entry| entry.token),
            Some(token),
            "detach runs after the tracker recorded the page as swapped"
        );
        if let Some((target, error)) = self.detach_failure.get()
            && target.is_none_or(|wanted| wanted == addr)
        {
            self.detach_failure.set(None);
            return Err(error);
        }
        let page = Self::index(addr);
        if self.leaf(page) & VALID == 0 {
            return Err(AddressSpaceError::NotCommitted);
        }
        let frame = self.frame_of(page);
        self.set_leaf(page, swap_word(token));
        self.pending_frames.borrow_mut().push((page, frame));
        Ok(frame)
    }

    fn detached(&self, start: VirtAddr, pages: usize) {
        self.detached_runs.borrow_mut().push((start.raw(), pages));
        let first = Self::index(start);
        let end = first + pages;
        let late_store = self.late_store.get();
        let mut pending = self.pending_frames.borrow_mut();
        pending.retain(|&(page, frame)| {
            if (first..end).contains(&page) {
                if let Some(byte) = late_store {
                    // SAFETY: `frame` is still allocated and exclusively owned by this test.
                    unsafe { frame.as_ptr().write(byte) };
                    // SAFETY: `PAGE - 1 < PAGE`, so the offset stays within `frame`.
                    let tail = unsafe { frame.as_ptr().add(PAGE - 1) };
                    // SAFETY: `tail` points to the last byte of the live `frame`.
                    unsafe { tail.write(byte) };
                }
                false
            } else {
                true
            }
        });
        self.allocated_at_detach.set(allocated_bytes());
    }

    fn attach(
        &self,
        tracker: &ReservationTracker,
        addr: VirtAddr,
        expected: SwapToken,
        frame: NonNull<u8>,
        flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        assert!(
            tracker.swap_entry(addr).is_none(),
            "attach runs after the tracker counted the page committed again"
        );
        if let Some(error) = self.attach_failure.take() {
            return Err(error);
        }
        let page = Self::index(addr);
        if self.swapped_token(addr) != Some(expected) {
            return Err(AddressSpaceError::NotSwapped);
        }
        self.attached_flags.set(Some(flags));
        self.set_leaf(
            page,
            (frame.as_ptr() as u64 & FRAME_MASK) | VALID | ACCESSED,
        );
        Ok(())
    }

    fn clear_swapped(&self, addr: VirtAddr) {
        if self.swapped_token(addr).is_some() {
            self.set_leaf(Self::index(addr), 0);
        }
    }

    fn test_and_clear_accessed(&self, addr: VirtAddr) -> Option<PageAge> {
        let leaf = &self.leaves[Self::index(addr)];
        if leaf.load(Ordering::Acquire) & VALID == 0 {
            return None;
        }
        let previous = leaf.fetch_and(!ACCESSED, Ordering::AcqRel);
        Some(if previous & ACCESSED != 0 {
            PageAge::Hot
        } else {
            PageAge::Cold
        })
    }

    fn accessed_cleared(&self, start: VirtAddr, pages: usize) {
        self.cleared_runs.borrow_mut().push((start.raw(), pages));
    }
}

fn reservation() -> (ReservationTracker, VirtRange) {
    let mut tracker = ReservationTracker::new();
    let range = VirtRange::new(page_addr(0), MODEL_PAGES * PAGE);
    tracker.reserve(range);
    (tracker, range)
}

fn commit(tracker: &mut ReservationTracker, first: usize, pages: usize) -> VirtRange {
    let range = VirtRange::new(page_addr(first), pages * PAGE);
    tracker
        .record_commit(range, RW, OWNER)
        .expect("commit bookkeeping");
    range
}

fn read_page(frame: NonNull<u8>) -> Vec<u8> {
    // SAFETY: tests only read frames they hold.
    unsafe { core::slice::from_raw_parts(frame.as_ptr(), PAGE).to_vec() }
}

fn detach_one(
    space: &SwapSpace,
    tracker: &mut ReservationTracker,
    format: &ModelFormat,
    addr: VirtAddr,
    tok: SwapToken,
) -> Result<DetachedPage, AddressSpaceError> {
    let mut out = Vec::new();
    space.detach_pages(tracker, format, &[(addr, tok)], &mut out);
    assert_eq!(out.len(), 1);
    out.pop().unwrap()
}

fn swap_out_one(
    space: &SwapSpace,
    tracker: &mut ReservationTracker,
    format: &ModelFormat,
    addr: VirtAddr,
    tok: SwapToken,
) -> Result<(PageFlags, Vec<u8>), AddressSpaceError> {
    let detached = detach_one(space, tracker, format, addr, tok)?;
    let flags = detached.flags();
    let bytes = detached.bytes().to_vec();
    space.free_detached_page(detached);
    Ok((flags, bytes))
}

#[test]
fn the_page_is_read_after_the_leaf_is_replaced() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    commit(&mut tracker, 0, 1);
    format.map_frame(0, 0xAB);
    format.late_store.set(Some(0x5A));

    let (flags, out) =
        swap_out_one(&space, &mut tracker, &format, page_addr(0), token(7)).expect("swap out");

    assert_eq!(flags, RW);
    assert_eq!(
        (out[0], out[PAGE - 1]),
        (0x5A, 0x5A),
        "a store that lands before the shootdown completes must be in the swapped image"
    );
    assert!(out[1..PAGE - 1].iter().all(|&byte| byte == 0xAB));
    assert_eq!(format.swapped_token(page_addr(0)), Some(token(7)));
    assert_eq!(
        tracker.swap_entry(page_addr(0)).map(|entry| entry.token),
        Some(token(7))
    );
    assert_eq!(*format.detached_runs.borrow(), [(page_addr(0).raw(), 1)]);
}

#[test]
fn swap_out_frees_exactly_the_frame_after_detach_returns() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    commit(&mut tracker, 0, 1);
    let before = allocated_bytes();
    format.map_frame(0, 1);
    assert_eq!(allocated_bytes(), before + PAGE);

    let detached =
        detach_one(&space, &mut tracker, &format, page_addr(0), token(1)).expect("detach");

    assert_eq!(
        format.allocated_at_detach.get(),
        before + PAGE,
        "the frame is still allocated when the shootdown completes, so the caller can read it"
    );
    assert_eq!(
        allocated_bytes(),
        before + PAGE,
        "the frame stays allocated until free_detached_page runs"
    );
    space.free_detached_page(detached);
    assert_eq!(
        allocated_bytes(),
        before,
        "and it is freed once, afterwards"
    );
}

#[test]
fn a_failed_detach_frees_nothing_and_leaves_the_page_committed() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    commit(&mut tracker, 0, 1);
    format.map_frame(0, 1);
    let held = allocated_bytes();
    format
        .detach_failure
        .set(Some((None, AddressSpaceError::NotCommitted)));

    assert_eq!(
        detach_one(&space, &mut tracker, &format, page_addr(0), token(1)).unwrap_err(),
        AddressSpaceError::NotCommitted
    );

    assert_eq!(allocated_bytes(), held);
    assert!(format.detached_runs.borrow().is_empty());
    assert!(tracker.swap_entry(page_addr(0)).is_none());
    assert_eq!(tracker.owned_resident_bytes(OWNER), PAGE as u64);
    assert!(
        format.leaf(0) & VALID != 0,
        "the leaf must still be the present one"
    );
}

#[test]
fn detach_checks_alignment_before_touching_anything() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    commit(&mut tracker, 0, 1);
    format.map_frame(0, 1);

    assert_eq!(
        detach_one(
            &space,
            &mut tracker,
            &format,
            VirtAddr::new(page_addr(0).raw() + 8),
            token(1),
        )
        .unwrap_err(),
        AddressSpaceError::Misaligned
    );
    assert!(format.detached_runs.borrow().is_empty());
    assert!(tracker.swap_entry(page_addr(0)).is_none());
}

#[test]
fn a_page_comes_back_with_its_bytes_flags_and_token() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    commit(&mut tracker, 0, 1);
    format.map_frame(0, 0x33);
    let (_, out) =
        swap_out_one(&space, &mut tracker, &format, page_addr(0), token(9)).expect("swap out");
    let after_out = allocated_bytes();

    let returned = space
        .swap_in_page(&mut tracker, &format, page_addr(0), &out)
        .expect("swap in");

    assert_eq!(returned, token(9));
    assert_eq!(allocated_bytes(), after_out + PAGE, "one frame allocated");
    assert_eq!(read_page(format.frame_of(0)), out);
    assert_eq!(format.attached_flags.get(), Some(RW));
    assert!(tracker.swap_entry(page_addr(0)).is_none());
    assert_eq!(tracker.owned_resident_bytes(OWNER), PAGE as u64);
}

#[test]
fn a_refused_reinstatement_leaves_the_page_swapped_and_returns_the_frame() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    commit(&mut tracker, 0, 1);
    format.map_frame(0, 0x44);
    let (_, out) =
        swap_out_one(&space, &mut tracker, &format, page_addr(0), token(5)).expect("swap out");
    let after_out = allocated_bytes();
    format
        .attach_failure
        .set(Some(AddressSpaceError::OutOfFrames));

    assert_eq!(
        space.swap_in_page(&mut tracker, &format, page_addr(0), &out),
        Err(AddressSpaceError::OutOfFrames)
    );

    assert_eq!(
        allocated_bytes(),
        after_out,
        "the frame went back to the pool"
    );
    assert_eq!(
        tracker.swap_entry(page_addr(0)).map(|entry| entry.token),
        Some(token(5)),
        "the tracker still holds the page swapped out, under the same token"
    );
    assert_eq!(tracker.owned_resident_bytes(OWNER), 0);
    assert_eq!(format.swapped_token(page_addr(0)), Some(token(5)));

    // And the rollback is complete enough that the retry succeeds.
    space
        .swap_in_page(&mut tracker, &format, page_addr(0), &out)
        .expect("retry");
    assert_eq!(read_page(format.frame_of(0)), out);
}

#[test]
fn swapping_in_a_page_the_tracker_does_not_hold_swapped_is_refused() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    commit(&mut tracker, 0, 1);
    format.map_frame(0, 1);
    let held = allocated_bytes();

    assert_eq!(
        space.swap_in_page(&mut tracker, &format, page_addr(0), &vec![0_u8; PAGE]),
        Err(AddressSpaceError::NotSwapped)
    );
    assert_eq!(
        allocated_bytes(),
        held,
        "no frame is taken for a refused page"
    );
}

#[test]
#[should_panic(expected = "swap bookkeeping and the page table disagree")]
fn a_leaf_that_disagrees_with_the_tracker_is_an_invariant_violation() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    commit(&mut tracker, 0, 1);
    format.map_frame(0, 1);
    let (_, out) =
        swap_out_one(&space, &mut tracker, &format, page_addr(0), token(5)).expect("swap out");
    // The leaf now names another token than the tracker's entry.
    format.set_leaf(0, swap_word(token(6)));

    let _ = space.swap_in_page(&mut tracker, &format, page_addr(0), &out);
}

fn swapped_out_pages(
    space: &SwapSpace,
    tracker: &mut ReservationTracker,
    format: &ModelFormat,
    pages: usize,
) {
    let requests: Vec<(VirtAddr, SwapToken)> = (0..pages)
        .map(|page| {
            format.map_frame(page, page as u8);
            (page_addr(page), token(page as u32 + 1))
        })
        .collect();
    let mut out = Vec::new();
    space.detach_pages(tracker, format, &requests, &mut out);
    for outcome in out {
        space.free_detached_page(outcome.expect("detach"));
    }
}

fn drained(space: &SwapSpace) -> Vec<SwapToken> {
    let mut tokens = Vec::new();
    let count = space.drain_orphaned_swap_tokens(|token| tokens.push(token));
    assert_eq!(count, tokens.len());
    tokens.sort();
    tokens
}

#[test]
fn committing_over_swapped_pages_discards_their_entries() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    commit(&mut tracker, 0, 3);
    swapped_out_pages(&space, &mut tracker, &format, 3);

    let over = VirtRange::new(page_addr(0), 3 * PAGE);
    space.discard(&format, tracker.take_swap_entries_in(over));
    commit(&mut tracker, 0, 3);

    assert!((0..3).all(|page| format.leaf(page) == 0));
    assert_eq!(drained(&space), [token(1), token(2), token(3)]);
    assert!(drained(&space).is_empty(), "each token drains exactly once");
}

#[test]
fn a_subrange_decommit_discards_only_the_entries_inside_it() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    commit(&mut tracker, 0, 3);
    swapped_out_pages(&space, &mut tracker, &format, 3);

    let middle = VirtRange::new(page_addr(1), PAGE);
    space.discard(&format, tracker.take_swap_entries_in(middle));

    assert_eq!(format.leaf(1), 0);
    assert_eq!(format.swapped_token(page_addr(0)), Some(token(1)));
    assert_eq!(format.swapped_token(page_addr(2)), Some(token(3)));
    assert_eq!(drained(&space), [token(2)]);
}

#[test]
fn releasing_a_reservation_surrenders_every_token_it_held() {
    let _turn = serialise();
    let (mut tracker, range) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    commit(&mut tracker, 0, 3);
    swapped_out_pages(&space, &mut tracker, &format, 3);

    let released = tracker.release(range).expect("release");
    space.discard(&format, released.swapped);

    assert!((0..3).all(|page| format.leaf(page) == 0));
    assert_eq!(drained(&space), [token(1), token(2), token(3)]);
}

#[test]
fn a_page_is_hot_for_one_scan_and_cold_for_the_next() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    commit(&mut tracker, 0, 3);
    (0..3).for_each(|page| format.map_flag_only(page));
    let mut ages = Vec::new();

    let visited = space.scan_committed_pages(&tracker, &format, OWNER.raw(), |_, flags, age| {
        assert_eq!(flags, RW);
        ages.push(age);
        true
    });
    assert_eq!(visited, 3);
    assert_eq!(ages, [PageAge::Hot; 3]);

    // Something touches the middle page between the two scans.
    format.set_leaf(1, VALID | ACCESSED);
    ages.clear();
    space.scan_committed_pages(&tracker, &format, OWNER.raw(), |_, _, age| {
        ages.push(age);
        true
    });
    assert_eq!(ages, [PageAge::Cold, PageAge::Hot, PageAge::Cold]);
}

#[test]
fn a_scan_skips_pages_that_are_not_present_and_other_owners() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    commit(&mut tracker, 0, 3);
    format.map_flag_only(0);
    format.map_flag_only(2);
    tracker
        .record_commit(VirtRange::new(page_addr(3), PAGE), RW, MemoryOwner::new(99))
        .expect("other owner");
    format.map_flag_only(3);
    let mut seen = Vec::new();

    let visited = space.scan_committed_pages(&tracker, &format, OWNER.raw(), |addr, _, _| {
        seen.push(addr);
        true
    });

    assert_eq!(visited, 2, "page 1 was never touched and is not counted");
    assert_eq!(seen, [page_addr(0), page_addr(2)]);
}

#[test]
fn cleared_flags_are_reported_in_runs_of_consecutive_pages() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    let pages = 2 * AGE_BATCH_PAGES + 44;
    commit(&mut tracker, 0, pages);
    (0..pages).for_each(|page| format.map_flag_only(page));

    space.scan_committed_pages(&tracker, &format, OWNER.raw(), |_, _, _| true);

    assert_eq!(
        *format.cleared_runs.borrow(),
        [
            (page_addr(0).raw(), AGE_BATCH_PAGES),
            (page_addr(AGE_BATCH_PAGES).raw(), AGE_BATCH_PAGES),
            (page_addr(2 * AGE_BATCH_PAGES).raw(), 44),
        ],
        "one report per full batch and one for the tail"
    );
}

#[test]
fn a_run_never_spans_a_page_that_was_not_cleared() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    commit(&mut tracker, 0, 4);
    (0..4).for_each(|page| format.map_flag_only(page));
    // Page 1 was already cold, so the scan clears nothing there.
    format.set_leaf(1, VALID);

    space.scan_committed_pages(&tracker, &format, OWNER.raw(), |_, _, _| true);

    assert_eq!(
        *format.cleared_runs.borrow(),
        [(page_addr(0).raw(), 1), (page_addr(2).raw(), 2),],
        "a report covers exactly the pages whose flag was cleared"
    );
}

#[test]
fn a_visitor_that_stops_ends_the_scan_and_reports_what_it_cleared() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    commit(&mut tracker, 0, 8);
    (0..8).for_each(|page| format.map_flag_only(page));
    let mut seen = 0;

    let visited = space.scan_committed_pages(&tracker, &format, OWNER.raw(), |_, _, _| {
        seen += 1;
        seen < 3
    });

    assert_eq!(visited, 3);
    assert_eq!(*format.cleared_runs.borrow(), [(page_addr(0).raw(), 3)]);
    assert_eq!(
        format.leaf(3) & ACCESSED,
        ACCESSED,
        "later pages are left alone"
    );
}

#[test]
fn a_substituted_page_is_never_detached_or_freed() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    commit(&mut tracker, 0, 1);
    // The frame stands for memory a substitution shows here: someone
    // else's, which the swap path must neither take nor free.
    let shown = format.map_frame(0, 0xC3);
    tracker
        .record_substitute(VirtRange::new(page_addr(0), PAGE))
        .expect("substitute");
    let held = allocated_bytes();
    let leaf = format.leaf(0);

    assert_eq!(
        detach_one(&space, &mut tracker, &format, page_addr(0), token(1)).unwrap_err(),
        AddressSpaceError::Substituted
    );

    assert_eq!(
        format.leaf(0),
        leaf,
        "the leaf still shows the substitution"
    );
    assert_eq!(allocated_bytes(), held, "nothing was freed");
    assert!(tracker.swap_entry(page_addr(0)).is_none());
    deallocate_user_frame_on(ProcessorId::new(0), shown);
}

#[test]
fn a_scan_neither_ages_nor_offers_substituted_pages() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    commit(&mut tracker, 0, 3);
    (0..3).for_each(|page| format.map_flag_only(page));
    tracker
        .record_substitute(VirtRange::new(page_addr(1), PAGE))
        .expect("substitute");
    let mut seen = Vec::new();

    let visited = space.scan_committed_pages(&tracker, &format, OWNER.raw(), |addr, _, _| {
        seen.push(addr);
        true
    });

    assert_eq!(visited, 2);
    assert_eq!(seen, [page_addr(0), page_addr(2)]);
    assert_eq!(
        format.leaf(1) & ACCESSED,
        ACCESSED,
        "the substituted leaf's accessed flag is not the scan's to clear"
    );
}

#[test]
fn substituting_a_swapped_page_queues_its_token_and_keeps_the_new_leaf() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    commit(&mut tracker, 0, 2);
    swapped_out_pages(&space, &mut tracker, &format, 2);
    // What a backend does before the bookkeeping: both leaves now show
    // the substituted memory.
    (0..2).for_each(|page| format.map_flag_only(page));
    let substituted = VirtRange::new(page_addr(0), 2 * PAGE);

    space.discard(
        &format,
        tracker
            .record_substitute(substituted)
            .expect("substitute")
            .swapped,
    );

    assert!(
        (0..2).all(|page| format.leaf(page) == VALID | ACCESSED),
        "discard leaves a leaf that is no longer a swap entry alone"
    );
    assert_eq!(drained(&space), [token(1), token(2)]);
    assert_eq!(
        space.swap_in_page(&mut tracker, &format, page_addr(0), &[0_u8; PAGE]),
        Err(AddressSpaceError::NotSwapped),
        "a substituted page has nothing to swap back in"
    );
}

#[test]
fn detach_batch_issues_one_shootdown_per_contiguous_run_and_keeps_frames_allocated() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    let before = allocated_bytes();
    commit(&mut tracker, 0, 8);
    let pages = [0, 1, 2, 5, 6];
    for (idx, &page) in pages.iter().enumerate() {
        format.map_frame(page, 0x20 + idx as u8);
    }
    format.late_store.set(Some(0xEE));
    let requests: Vec<(VirtAddr, SwapToken)> = pages
        .iter()
        .enumerate()
        .map(|(idx, &page)| (page_addr(page), token(idx as u32 + 1)))
        .collect();

    let mut out = Vec::new();
    space.detach_pages(&mut tracker, &format, &requests, &mut out);

    assert_eq!(out.len(), pages.len());
    assert_eq!(
        *format.detached_runs.borrow(),
        [(page_addr(0).raw(), 3), (page_addr(5).raw(), 2)],
        "one shootdown per contiguous run of detached pages"
    );
    assert_eq!(
        allocated_bytes(),
        before + pages.len() * PAGE,
        "every detached frame stays allocated until freed"
    );
    for (idx, outcome) in out.into_iter().enumerate() {
        let detached = outcome.expect("detached");
        assert_eq!(detached.addr(), page_addr(pages[idx]));
        assert_eq!(detached.token(), token(idx as u32 + 1));
        assert_eq!(detached.flags(), RW);
        let bytes = detached.bytes();
        assert_eq!(
            (bytes[0], bytes[PAGE - 1]),
            (0xEE, 0xEE),
            "late store before shootdown is visible on every detached page"
        );
        assert!(bytes[1..PAGE - 1].iter().all(|&b| b == 0x20 + idx as u8));
        space.free_detached_page(detached);
    }
    assert_eq!(allocated_bytes(), before);
}

#[test]
fn detach_batch_with_format_failure_in_the_middle_splits_runs_and_preserves_failed_page() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    let before = allocated_bytes();
    commit(&mut tracker, 0, 5);
    let mut frames = Vec::new();
    for page in 0..5 {
        frames.push(format.map_frame(page, 0x30 + page as u8));
    }
    format
        .detach_failure
        .set(Some((Some(page_addr(2)), AddressSpaceError::NotCommitted)));
    let requests: Vec<(VirtAddr, SwapToken)> = (0..5)
        .map(|page| (page_addr(page), token(page as u32 + 1)))
        .collect();

    let mut out = Vec::new();
    space.detach_pages(&mut tracker, &format, &requests, &mut out);

    assert_eq!(out.len(), 5);
    assert_eq!(
        *format.detached_runs.borrow(),
        [(page_addr(0).raw(), 2), (page_addr(3).raw(), 2)],
        "shootdowns cover only detached pages and never span the failed page in the middle"
    );
    assert_eq!(
        allocated_bytes(),
        before + 5 * PAGE,
        "no frame is freed during detach_pages"
    );

    let mut iter = out.into_iter();
    let d0 = iter.next().unwrap().expect("page 0 detached");
    let d1 = iter.next().unwrap().expect("page 1 detached");
    assert_eq!(
        iter.next().unwrap().unwrap_err(),
        AddressSpaceError::NotCommitted,
        "middle page reports its format failure"
    );
    let d3 = iter.next().unwrap().expect("page 3 detached");
    let d4 = iter.next().unwrap().expect("page 4 detached");

    // Failed middle page stays committed with its original leaf and frame intact.
    assert!(tracker.swap_entry(page_addr(2)).is_none());
    assert_eq!(tracker.owned_resident_bytes(OWNER), PAGE as u64);
    assert_eq!(format.frame_of(2), frames[2]);
    assert_eq!(read_page(frames[2]), vec![0x32; PAGE]);

    for (detached, expected_fill) in [(d0, 0x30), (d1, 0x31), (d3, 0x33), (d4, 0x34)] {
        assert!(detached.bytes().iter().all(|&b| b == expected_fill));
        space.free_detached_page(detached);
    }
    assert_eq!(
        allocated_bytes(),
        before + PAGE,
        "only the untouched middle page's frame remains allocated"
    );
    deallocate_user_frame_on(ProcessorId::new(0), frames[2]);
    assert_eq!(allocated_bytes(), before);
}

#[test]
fn detach_batch_with_tracker_failure_in_the_middle_splits_runs_and_preserves_failed_page() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    let before = allocated_bytes();
    commit(&mut tracker, 0, 5);
    let mut frames = Vec::new();
    for page in 0..5 {
        frames.push(format.map_frame(page, 0x40 + page as u8));
    }
    tracker
        .record_substitute(VirtRange::new(page_addr(2), PAGE))
        .expect("substitute middle page");
    let middle_leaf = format.leaf(2);
    let requests: Vec<(VirtAddr, SwapToken)> = (0..5)
        .map(|page| (page_addr(page), token(page as u32 + 1)))
        .collect();

    let mut out = Vec::new();
    space.detach_pages(&mut tracker, &format, &requests, &mut out);

    assert_eq!(
        *format.detached_runs.borrow(),
        [(page_addr(0).raw(), 2), (page_addr(3).raw(), 2)]
    );
    assert_eq!(format.leaf(2), middle_leaf);
    assert!(tracker.swap_entry(page_addr(2)).is_none());
    for (idx, outcome) in out.into_iter().enumerate() {
        if idx == 2 {
            assert_eq!(outcome.unwrap_err(), AddressSpaceError::Substituted);
        } else {
            let detached = outcome.expect("detached");
            assert!(detached.bytes().iter().all(|&b| b == 0x40 + idx as u8));
            space.free_detached_page(detached);
        }
    }
    deallocate_user_frame_on(ProcessorId::new(0), frames[2]);
    assert_eq!(allocated_bytes(), before);
}

#[test]
fn put_back_remaps_the_same_frame_without_allocating_or_shooting_down() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    let before = allocated_bytes();
    commit(&mut tracker, 0, 1);
    let original_frame = format.map_frame(0, 0x77);

    let detached =
        detach_one(&space, &mut tracker, &format, page_addr(0), token(11)).expect("detach");
    assert_eq!(detached.frame(), original_frame);
    assert_eq!(allocated_bytes(), before + PAGE);

    // A protect while detached updates the flags put_back_page installs.
    tracker
        .record_protect(VirtRange::new(page_addr(0), PAGE), PageFlags::READ)
        .expect("protect while detached");
    format.detached_runs.borrow_mut().clear();

    space
        .put_back_page(&mut tracker, &format, detached)
        .expect("put back");

    assert_eq!(
        format.frame_of(0),
        original_frame,
        "put_back_page must remap the exact same frame"
    );
    assert_eq!(
        allocated_bytes(),
        before + PAGE,
        "put_back_page must allocate nothing"
    );
    assert!(
        format.detached_runs.borrow().is_empty(),
        "put_back_page needs no shootdown"
    );
    assert_eq!(format.attached_flags.get(), Some(PageFlags::READ));
    assert_eq!(read_page(original_frame), vec![0x77; PAGE]);
    assert!(tracker.swap_entry(page_addr(0)).is_none());
    assert_eq!(tracker.owned_resident_bytes(OWNER), PAGE as u64);

    deallocate_user_frame_on(ProcessorId::new(0), original_frame);
    assert_eq!(allocated_bytes(), before);
}

#[test]
fn put_back_failure_paths_return_the_detached_page_without_leaking() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    let before = allocated_bytes();
    commit(&mut tracker, 0, 2);
    let frame0 = format.map_frame(0, 0x81);
    let frame1 = format.map_frame(1, 0x82);

    let mut out = Vec::new();
    space.detach_pages(
        &mut tracker,
        &format,
        &[(page_addr(0), token(1)), (page_addr(1), token(2))],
        &mut out,
    );
    let mut iter = out.into_iter();
    let d0 = iter.next().unwrap().expect("detach 0");
    let d1 = iter.next().unwrap().expect("detach 1");

    // 1. Page 0 is discarded while detached: put_back_page returns NotSwapped
    //    and hands back the DetachedPage so the caller can free its frame.
    space.discard(
        &format,
        tracker.take_swap_entries_in(VirtRange::new(page_addr(0), PAGE)),
    );
    let err0 = space
        .put_back_page(&mut tracker, &format, d0)
        .expect_err("discarded page is no longer swapped");
    assert_eq!(err0.error, AddressSpaceError::NotSwapped);
    assert_eq!(err0.page.frame(), frame0);
    space.free_detached_page(err0.page);
    assert_eq!(allocated_bytes(), before + PAGE);

    // 2. Page 1 hits a transient format attach error: tracker restores the
    //    swap entry, the frame stays owned by PutBackError::page, and a retry
    //    succeeds with the exact same frame.
    format
        .attach_failure
        .set(Some(AddressSpaceError::InvalidFlags));
    let err1 = space
        .put_back_page(&mut tracker, &format, d1)
        .expect_err("transient format error");
    assert_eq!(err1.error, AddressSpaceError::InvalidFlags);
    assert_eq!(err1.page.frame(), frame1);
    assert_eq!(
        tracker.swap_entry(page_addr(1)).map(|e| e.token),
        Some(token(2))
    );
    space
        .put_back_page(&mut tracker, &format, err1.page)
        .expect("retry put back");
    assert_eq!(format.frame_of(1), frame1);
    assert_eq!(read_page(frame1), vec![0x82; PAGE]);

    deallocate_user_frame_on(ProcessorId::new(0), frame1);
    assert_eq!(allocated_bytes(), before);
}

#[test]
fn has_swapped_pages_tracks_detach_put_back_swap_in_and_discard() {
    let _turn = serialise();
    let (mut tracker, _) = reservation();
    let format = ModelFormat::new();
    let space = SwapSpace::new();
    let before = allocated_bytes();
    assert!(!space.has_swapped_pages());

    commit(&mut tracker, 0, 4);
    let _f0 = format.map_frame(0, 0x11);
    let f1 = format.map_frame(1, 0x22);
    let _f2 = format.map_frame(2, 0x33);
    // Page 3 is intentionally not mapped in `format` so `format.detach` fails.
    assert!(
        detach_one(&space, &mut tracker, &format, page_addr(3), token(99)).is_err(),
        "unmapped page fails detach"
    );
    assert!(
        !space.has_swapped_pages(),
        "a failed detach must not leave swapped_pages non-zero"
    );

    let mut out = Vec::new();
    space.detach_pages(
        &mut tracker,
        &format,
        &[
            (page_addr(0), token(1)),
            (page_addr(1), token(2)),
            (page_addr(2), token(3)),
        ],
        &mut out,
    );
    assert!(space.has_swapped_pages());
    let mut iter = out.into_iter();
    let d0 = iter.next().unwrap().expect("detach 0");
    let d1 = iter.next().unwrap().expect("detach 1");
    let d2 = iter.next().unwrap().expect("detach 2");

    // 1. Re-attach page 1 via put_back_page.
    space
        .put_back_page(&mut tracker, &format, d1)
        .expect("put back page 1");
    assert!(space.has_swapped_pages());

    // 2. Swap page 0 back in via swap_in_page.
    space.free_detached_page(d0);
    space
        .swap_in_page(&mut tracker, &format, page_addr(0), &[0x11; PAGE])
        .expect("swap in page 0");
    assert!(space.has_swapped_pages());

    // 3. Discard the last swapped page (page 2).
    space.free_detached_page(d2);
    space.discard(
        &format,
        tracker.take_swap_entries_in(VirtRange::new(page_addr(2), PAGE)),
    );
    assert!(
        !space.has_swapped_pages(),
        "count returns to zero once every swapped page is restored or discarded"
    );

    deallocate_user_frame_on(ProcessorId::new(0), format.frame_of(0));
    deallocate_user_frame_on(ProcessorId::new(0), f1);
    assert_eq!(allocated_bytes(), before);
}
