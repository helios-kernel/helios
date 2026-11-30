//! Free-page reporting bookkeeping shared by the kernel's frame pools.
//!
//! Reporting a run of free memory to a consumer outside the kernel — a
//! virtio balloon telling its host, a migration hint — buys the host the
//! right to throw that memory away. The frames stay the guest's to
//! allocate; their *contents* do not survive. The allocator therefore
//! has to remember which free frames it has shown to someone, so the
//! next hand-out zeroes them even when the caller opted out of zeroing.
//!
//! One bit per frame is the exact answer and the only one that survives
//! a run being split across several later allocations: a range-set would
//! have to split its records, and a bounded range-set would have to drop
//! one, which is exactly the case where the guarantee matters.
//!
//! # Concurrency contract
//!
//! The span (`base_frame`, `frames`, and `words` backing) is established
//! during single-processor pool initialization through
//! [`ReportedFrames::cover`] (`&mut self`) and is immutable once shared.
//! Every runtime operation (`mark`, `take_bytes`, `count`) is lock-free
//! over `AtomicU64` bitmap words and a cache-padded `AtomicUsize` count:
//! - [`ReportedFrames::take_bytes`] checks `count` with an `Acquire` load
//!   first; when nothing is reported it returns `false` without touching
//!   the bitmap or taking any lock. When frames are reported, it reads
//!   the overlapping bitmap words first and issues `fetch_and` (`AcqRel`)
//!   only on words that actually carry a set bit in the covered range.
//! - [`ReportedFrames::mark`] sets bits with `fetch_or` (`AcqRel`) and
//!   adds only the bits that transitioned `0 -> 1` to `count` (`Release`).
//! - Every frame is owned exclusively while marked (before returning to
//!   the pool) and owned exclusively while taken (after allocation), so
//!   distinct processors only ever share a word through distinct bits.

extern crate alloc;

use alloc::vec::Vec;
use core::future::Future;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crossbeam_utils::CachePadded;
use helios_hal::pmm::{PhysFrame, PhysFrameRange};

/// Runs a single [`visit_free_runs`] pass holds at once.
///
/// A pass takes every run it visits out of the pool for the duration of
/// the visit, so the bound is what keeps a report from emptying the pool
/// under a concurrent allocator on another processor. It has to be large
/// enough to cover a meaningful share of an idle pool in one pass: a
/// pass always gets the same runs off the free list, so what it does not
/// reach in one go it will not reach in the next one either.
pub(crate) const MAX_FREE_RUN_BATCH: usize = 256;

const BITS_PER_WORD: usize = u64::BITS as usize;

/// The frames a pool has shown to a free-page consumer.
pub(crate) struct ReportedFrames {
    base_frame: usize,
    frames: usize,
    words: Vec<AtomicU64>,
    /// Number of currently marked frames. Alone on its cache line so
    /// concurrent `take_bytes` fast-path loads never share a line with
    /// unrelated node fields, and written only when bits actually change.
    count: CachePadded<AtomicUsize>,
}

impl ReportedFrames {
    pub(crate) const fn new() -> Self {
        Self {
            base_frame: 0,
            frames: 0,
            words: Vec::new(),
            count: CachePadded::new(AtomicUsize::new(0)),
        }
    }

    /// Grows the map to cover the byte range `[start, end)`.
    ///
    /// Called once per memory region during single-processor pool
    /// construction, before any allocation is served from it.
    pub(crate) fn cover(&mut self, start: usize, end: usize) {
        if end <= start {
            return;
        }
        let first = start / PhysFrame::SIZE;
        let last = end.div_ceil(PhysFrame::SIZE);
        if self.frames == 0 {
            self.base_frame = first;
            self.frames = last - first;
            self.words = zero_atomic_words(self.frames.div_ceil(BITS_PER_WORD));
            return;
        }
        let base = self.base_frame.min(first);
        let span_end = (self.base_frame + self.frames).max(last);
        if base == self.base_frame && span_end == self.base_frame + self.frames {
            return;
        }
        let mut grown = zero_atomic_words((span_end - base).div_ceil(BITS_PER_WORD));
        for index in 0..self.frames {
            let word = *self.words[index / BITS_PER_WORD].get_mut();
            if word & (1_u64 << (index % BITS_PER_WORD)) != 0 {
                let moved = self.base_frame + index - base;
                *grown[moved / BITS_PER_WORD].get_mut() |= 1_u64 << (moved % BITS_PER_WORD);
            }
        }
        self.base_frame = base;
        self.frames = span_end - base;
        self.words = grown;
    }

    /// Records that `range` has been shown to a consumer.
    pub(crate) fn mark(&self, range: PhysFrameRange) {
        if range.is_empty() || self.frames == 0 {
            return;
        }
        let first = range.start.index();
        let last = first.saturating_add(range.frame_count);
        let pool_end = self.base_frame + self.frames;
        if last <= self.base_frame || first >= pool_end {
            return;
        }
        let rel_start = first.saturating_sub(self.base_frame);
        let rel_end = last.min(pool_end) - self.base_frame;
        let mut added = 0_usize;
        let mut idx = rel_start;
        while idx < rel_end {
            let word_idx = idx / BITS_PER_WORD;
            let bit_idx = idx % BITS_PER_WORD;
            let take = (rel_end - idx).min(BITS_PER_WORD - bit_idx);
            let mask = bit_mask(bit_idx, take);
            let prev = self.words[word_idx].fetch_or(mask, Ordering::AcqRel);
            added += (mask & !prev).count_ones() as usize;
            idx += take;
        }
        if added != 0 {
            self.count.fetch_add(added, Ordering::Release);
        }
    }

    /// Clears the bytes `[start, start + len)` and reports whether any
    /// of them had been shown to a consumer, and therefore have to be
    /// zeroed before they are used again.
    ///
    /// A pool that serves sub-frame allocations can hand out part of a
    /// frame that was reported. Only the frames the allocation covers
    /// whole are cleared: the rest stay marked, so the next caller that
    /// lands in one is zeroed too rather than reading whatever the
    /// consumer left behind.
    #[must_use]
    pub(crate) fn take_bytes(&self, start: usize, len: usize) -> bool {
        if len == 0 || self.frames == 0 || self.count.load(Ordering::Acquire) == 0 {
            return false;
        }
        let end = start.saturating_add(len);
        let touched_start = start / PhysFrame::SIZE;
        let touched_end = end.div_ceil(PhysFrame::SIZE);
        let pool_end = self.base_frame + self.frames;
        if touched_end <= self.base_frame || touched_start >= pool_end {
            return false;
        }
        let rel_start = touched_start.saturating_sub(self.base_frame);
        let rel_end = touched_end.min(pool_end) - self.base_frame;

        let covered_start = start.div_ceil(PhysFrame::SIZE);
        let covered_end = end / PhysFrame::SIZE;
        let (cov_start, cov_end) = if covered_start < covered_end
            && covered_end > self.base_frame
            && covered_start < pool_end
        {
            (
                covered_start.saturating_sub(self.base_frame),
                covered_end.min(pool_end) - self.base_frame,
            )
        } else {
            (0, 0)
        };

        let mut found = false;
        let mut cleared = 0_usize;
        let mut idx = rel_start;
        while idx < rel_end {
            let word_idx = idx / BITS_PER_WORD;
            let bit_idx = idx % BITS_PER_WORD;
            let take = (rel_end - idx).min(BITS_PER_WORD - bit_idx);
            let inspect_mask = bit_mask(bit_idx, take);
            let word = self.words[word_idx].load(Ordering::Acquire);
            if word & inspect_mask != 0 {
                found = true;
                let clear_start = idx.max(cov_start);
                let clear_end = (idx + take).min(cov_end);
                if clear_start < clear_end {
                    let clear_mask = bit_mask(clear_start % BITS_PER_WORD, clear_end - clear_start);
                    if word & clear_mask != 0 {
                        let prev = self.words[word_idx].fetch_and(!clear_mask, Ordering::AcqRel);
                        cleared += (prev & clear_mask).count_ones() as usize;
                    }
                }
            }
            idx += take;
        }
        if cleared != 0 {
            self.count.fetch_sub(cleared, Ordering::Release);
        }
        found
    }

    /// How many frames are currently marked.
    pub(crate) fn count(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }
}

impl Default for ReportedFrames {
    fn default() -> Self {
        Self::new()
    }
}

fn zero_atomic_words(len: usize) -> Vec<AtomicU64> {
    let mut words = Vec::with_capacity(len);
    words.resize_with(len, || AtomicU64::new(0));
    words
}

fn bit_mask(bit_idx: usize, count: usize) -> u64 {
    debug_assert!(bit_idx < BITS_PER_WORD);
    debug_assert!(count > 0 && bit_idx + count <= BITS_PER_WORD);
    if count == BITS_PER_WORD {
        u64::MAX
    } else {
        ((1_u64 << count) - 1) << bit_idx
    }
}

/// Shows free runs of `min_frames` frames to `visit`, holding each one
/// out of the pool while it is visited.
///
/// `allocate` and `free` are the pool's own contiguous-run paths, taken
/// as closures so both kernel frame pools share this loop rather than
/// each growing their own copy. `allocate` must not itself consult the
/// reported bitmap: a report that zeroed the memory it is about to hand
/// back would pay for the whole pool on every pass.
pub(crate) async fn visit_free_runs<Allocate, Free, Visit, Visited>(
    reported: &ReportedFrames,
    min_frames: usize,
    max_runs: usize,
    mut allocate: Allocate,
    mut free: Free,
    mut visit: Visit,
) -> usize
where
    Allocate: FnMut(usize) -> Option<PhysFrameRange>,
    Free: FnMut(PhysFrameRange),
    Visit: FnMut(PhysFrameRange) -> Visited,
    Visited: Future<Output = ()>,
{
    if min_frames == 0 {
        return 0;
    }
    let bound = max_runs.min(MAX_FREE_RUN_BATCH);
    let mut held = [const { None }; MAX_FREE_RUN_BATCH];
    let mut visited = 0;
    while visited < bound {
        let Some(range) = allocate(min_frames) else {
            break;
        };
        visit(range).await;
        reported.mark(range);
        held[visited] = Some(range);
        visited += 1;
    }
    for range in held.into_iter().flatten() {
        free(range);
    }
    visited
}

#[cfg(test)]
mod tests {
    use super::{ReportedFrames, visit_free_runs};
    use helios_hal::pmm::{PhysFrame, PhysFrameRange};

    fn range(first: usize, frames: usize) -> PhysFrameRange {
        PhysFrameRange {
            start: PhysFrame::from_index(first),
            frame_count: frames,
        }
    }

    fn take(reported: &ReportedFrames, range: PhysFrameRange) -> bool {
        reported.take_bytes(range.start.phys_addr(), range.byte_size())
    }

    #[test]
    fn taking_a_marked_range_reports_it_and_clears_it() {
        let mut reported = ReportedFrames::new();
        reported.cover(0, 64 * PhysFrame::SIZE);

        assert!(!take(&reported, range(0, 4)), "nothing has been reported");
        reported.mark(range(8, 4));
        assert_eq!(reported.count(), 4);

        assert!(take(&reported, range(8, 4)));
        assert_eq!(reported.count(), 0);
        assert!(
            !take(&reported, range(8, 4)),
            "a range is only clobbered once per report"
        );
    }

    /// A reported run is routinely handed back in pieces, and every
    /// piece has to carry the clobbered mark that the run had.
    #[test]
    fn a_reported_run_stays_marked_where_it_was_not_taken() {
        let mut reported = ReportedFrames::new();
        reported.cover(0, 64 * PhysFrame::SIZE);
        reported.mark(range(16, 8));

        assert!(take(&reported, range(16, 2)));
        assert_eq!(reported.count(), 6);
        assert!(take(&reported, range(20, 4)));
        assert_eq!(reported.count(), 2);
        assert!(
            !take(&reported, range(0, 16)),
            "frames outside the reported run were never shown to anyone"
        );
    }

    /// Backends publish their memory a region at a time, and a later
    /// region can start below the first one.
    #[test]
    fn growing_the_map_downwards_keeps_the_marks_it_had() {
        let mut reported = ReportedFrames::new();
        reported.cover(64 * PhysFrame::SIZE, 128 * PhysFrame::SIZE);
        reported.mark(range(70, 2));

        reported.cover(0, 64 * PhysFrame::SIZE);
        assert_eq!(reported.count(), 2);
        assert!(take(&reported, range(70, 2)));
        assert_eq!(reported.count(), 0);
    }

    /// A frame outside every published region cannot be marked, and
    /// must not panic the caller that asks about it either.
    #[test]
    fn frames_outside_the_published_regions_are_never_marked() {
        let mut reported = ReportedFrames::new();
        reported.cover(0, 8 * PhysFrame::SIZE);
        reported.mark(range(100, 4));
        assert_eq!(reported.count(), 0);
        assert!(!take(&reported, range(100, 4)));
    }

    #[test]
    fn sub_frame_take_leaves_partial_frames_marked_and_clears_whole_interior_frames() {
        let mut reported = ReportedFrames::new();
        reported.cover(0, 16 * PhysFrame::SIZE);
        reported.mark(range(4, 3));
        assert_eq!(reported.count(), 3);

        // Half of frame 4, all of frame 5, half of frame 6.
        assert!(reported.take_bytes(
            4 * PhysFrame::SIZE + PhysFrame::SIZE / 2,
            2 * PhysFrame::SIZE
        ));
        assert_eq!(
            reported.count(),
            2,
            "only the completely covered interior frame 5 is cleared"
        );
        assert!(!take(&reported, range(5, 1)));
        assert!(take(&reported, range(4, 1)));
        assert!(take(&reported, range(6, 1)));
        assert_eq!(reported.count(), 0);
    }

    #[test]
    fn remarking_and_multi_word_ranges_keep_exact_atomic_counts() {
        let mut reported = ReportedFrames::new();
        reported.cover(0, 256 * PhysFrame::SIZE);

        // Span across three 64-frame words.
        reported.mark(range(32, 130));
        assert_eq!(reported.count(), 130);

        // Re-marking an overlapping slice must not double-count.
        reported.mark(range(60, 40));
        assert_eq!(reported.count(), 130);

        assert!(take(&reported, range(60, 80)));
        assert_eq!(reported.count(), 50);
        assert!(take(&reported, range(32, 130)));
        assert_eq!(reported.count(), 0);
    }

    #[test]
    fn concurrent_threads_mark_and_take_distinct_frames_in_shared_words() {
        let mut reported = ReportedFrames::new();
        reported.cover(0, 256 * PhysFrame::SIZE);

        std::thread::scope(|scope| {
            for thread in 0..4_usize {
                let reported = &reported;
                scope.spawn(move || {
                    for _ in 0..200 {
                        // Interleave frame indices across threads so every
                        // thread shares the same 64-bit bitmap words.
                        for slot in (thread..256).step_by(4) {
                            let run = range(slot, 1);
                            assert!(!take(reported, run));
                            reported.mark(run);
                            assert!(take(reported, run));
                            assert!(!take(reported, run));
                        }
                    }
                });
            }
        });
        assert_eq!(reported.count(), 0);
    }

    #[test]
    fn a_pass_visits_and_releases_every_run_it_took() {
        use futures_lite::future::block_on;
        let mut reported = ReportedFrames::new();
        reported.cover(0, 64 * PhysFrame::SIZE);
        let mut next = 0usize;
        let mut freed = alloc::vec::Vec::new();
        let mut seen = alloc::vec::Vec::new();

        let visited = block_on(visit_free_runs(
            &reported,
            4,
            3,
            |frames| {
                let run = range(next, frames);
                next += frames;
                Some(run)
            },
            |run| freed.push(run),
            |run| {
                seen.push(run);
                core::future::ready(())
            },
        ));

        assert_eq!(visited, 3);
        assert_eq!(seen, [range(0, 4), range(4, 4), range(8, 4)]);
        assert_eq!(freed, seen, "every visited run goes back to the pool");
        assert_eq!(reported.count(), 12);
    }

    #[test]
    fn a_pool_with_no_run_that_large_visits_nothing() {
        let mut reported = ReportedFrames::new();
        reported.cover(0, 64 * PhysFrame::SIZE);
        let visited = futures_lite::future::block_on(visit_free_runs(
            &reported,
            512,
            4,
            |_| None,
            |_| (),
            |_| core::future::ready(()),
        ));
        assert_eq!(visited, 0);
        assert_eq!(reported.count(), 0);
    }
}
