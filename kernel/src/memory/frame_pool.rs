use alloc::vec;
use alloc::vec::Vec;
use core::num::NonZeroUsize;
use core::ops::Range;
use core::ptr::{NonNull, with_exposed_provenance_mut};

use arrayvec::ArrayVec;
use frame_alloc::{
    AllocError, AllocatorStats, PageSize, PhysRange, PhysicalAllocator, Provenance, RegionInit,
    SummaryBuddyAllocator,
};
use helios_hal::pmm::PhysFrame;

use crate::MAX_BOOT_MEMORY_REGIONS;

const FRAME_ORDERS: usize = 32 - PhysFrame::SIZE.ilog2() as usize;
const BASE_FRAME: PageSize = PageSize::from_log2(PhysFrame::SIZE.ilog2() as u8);
const BITS_PER_WORD: usize = u64::BITS as usize;

struct PoolProvenance;

// SAFETY: `create` reconstructs a non-null direct-map pointer from a
// previously exposed pool frame address, and `destroy` exposes that
// provenance back as a `usize`.
unsafe impl Provenance for PoolProvenance {
    unsafe fn create(address: usize) -> NonNull<u8> {
        NonNull::new(with_exposed_provenance_mut(address))
            .expect("user frame pool metadata address is null")
    }

    unsafe fn destroy<T>(ptr: NonNull<T>) -> usize {
        ptr.as_ptr().expose_provenance()
    }
}

pub(super) struct FramePool {
    allocator: SummaryBuddyAllocator<FRAME_ORDERS, PoolProvenance>,
    pub(super) total_bytes: usize,
    pub(super) allocated_bytes: usize,
    /// First direct-map frame index covered by `allocated_bitmap`.
    base_frame: usize,
    /// Number of frames covered by `allocated_bitmap`.
    span_frames: usize,
    /// One bit per frame in `[base_frame, base_frame + span_frames)`: `1`
    /// while the frame is allocated out of `allocator` (including buddy
    /// metadata frames, live user allocations, lent chunks, and slab-cached
    /// frames before a slab drain).
    allocated_bitmap: Vec<u64>,
}

impl FramePool {
    pub(super) const fn new() -> Self {
        Self {
            allocator: SummaryBuddyAllocator::new(BASE_FRAME),
            total_bytes: 0,
            allocated_bytes: 0,
            base_frame: 0,
            span_frames: 0,
            allocated_bitmap: Vec::new(),
        }
    }

    pub(super) fn initialize(&mut self, regions: &[(usize, usize)]) {
        assert_eq!(
            self.total_bytes, 0,
            "user frame pool initialized more than once"
        );
        let mut usable = ArrayVec::<PhysRange, MAX_BOOT_MEMORY_REGIONS>::new();
        let mut total_bytes = 0_usize;
        for &(start, end) in regions {
            let len = end
                .checked_sub(start)
                .expect("user frame region ends before its start");
            total_bytes = total_bytes
                .checked_add(len)
                .expect("user frame capacity overflows");
            usable
                .try_push(PhysRange { base: start, len })
                .unwrap_or_else(|_| {
                    panic!("user frame map exceeds {MAX_BOOT_MEMORY_REGIONS} regions")
                });
        }
        assert!(
            total_bytes >= PhysFrame::SIZE,
            "user frame pool has no usable frames"
        );
        usable.sort_unstable_by_key(|region| region.base);
        let first = usable.first().expect("user frame map is empty").base;
        let last = usable.last().expect("user frame map is empty");
        let span = last
            .base
            .checked_add(last.len)
            .and_then(|end| end.checked_sub(first))
            .expect("user frame span overflows");
        let max_shift = total_bytes
            .ilog2()
            .min(BASE_FRAME.log2() as u32 + FRAME_ORDERS as u32 - 1);
        self.allocator =
            SummaryBuddyAllocator::with_max_page(BASE_FRAME, PageSize::from_log2(max_shift as u8));
        // SAFETY: `usable` lists disjoint physical memory regions backed by
        // direct-mapped RAM owned exclusively by this user frame pool.
        unsafe { self.allocator.try_init(first, span, &usable) }
            .unwrap_or_else(|error| panic!("invalid user frame map: {error:?}"));
        let reserved_frames = self.allocator.reserved_frames();
        let reserved_bytes = reserved_frames * PhysFrame::SIZE;
        self.total_bytes = total_bytes;
        self.allocated_bytes = reserved_bytes;
        self.base_frame = first / PhysFrame::SIZE;
        self.span_frames = span / PhysFrame::SIZE;
        self.allocated_bitmap = vec![0_u64; self.span_frames.div_ceil(BITS_PER_WORD)];
        if reserved_bytes > 0 {
            let host = usable
                .iter()
                .find(|range| range.len >= reserved_bytes)
                .expect("validated buddy allocator placed metadata in a usable region");
            self.mark_range(host.base, reserved_bytes, true);
        }
    }

    pub(super) fn allocate(&mut self, bytes: usize) -> Result<NonNull<u8>, AllocError> {
        assert!(
            bytes.is_power_of_two() && bytes >= PhysFrame::SIZE,
            "invalid user frame block size {bytes}"
        );
        let page = PageSize::from_log2(bytes.ilog2() as u8);
        let address = self.allocator.allocate_physical(page, NonZeroUsize::MIN)?;
        self.allocated_bytes += bytes;
        self.mark_range(address, bytes, true);
        Ok(NonNull::new(with_exposed_provenance_mut(address))
            .expect("user frame allocation is null"))
    }

    /// Allocates the largest available power-of-two buddy block in
    /// `[min_bytes, max_bytes]`.
    pub(super) fn allocate_largest_in(
        &mut self,
        min_bytes: usize,
        max_bytes: usize,
    ) -> Result<(NonNull<u8>, usize), AllocError> {
        assert!(
            min_bytes.is_power_of_two()
                && max_bytes.is_power_of_two()
                && min_bytes >= PhysFrame::SIZE
                && min_bytes <= max_bytes,
            "invalid user frame block range [{min_bytes}, {max_bytes}]"
        );
        if let Ok(ptr) = self.allocate(max_bytes) {
            return Ok((ptr, max_bytes));
        }
        let largest = self.allocator.largest_free_bytes().min(max_bytes);
        if largest < min_bytes {
            return Err(AllocError::OutOfMemory);
        }
        let ptr = self.allocate(largest)?;
        Ok((ptr, largest))
    }

    /// Returns a block previously allocated by [`Self::allocate`] to the pool.
    ///
    /// # Safety
    ///
    /// `ptr` must have been returned by [`Self::allocate`] on this pool with
    /// the exact same `bytes` block size, must not have been deallocated
    /// already, and must have no remaining references or aliases.
    pub(super) unsafe fn deallocate(&mut self, ptr: NonNull<u8>, bytes: usize) {
        assert!(
            bytes.is_power_of_two() && bytes >= PhysFrame::SIZE,
            "invalid user frame block size {bytes}"
        );
        let page = PageSize::from_log2(bytes.ilog2() as u8);
        let address = ptr.as_ptr().expose_provenance();
        // SAFETY: the caller guarantees `ptr` is an exclusively owned, live
        // block of size `bytes` previously allocated from `self.allocator`.
        unsafe {
            self.allocator
                .deallocate_physical(page, NonZeroUsize::MIN, address)
        };
        self.mark_range(address, bytes, false);
        self.allocated_bytes = self
            .allocated_bytes
            .checked_sub(bytes)
            .expect("user frame accounting underflow");
    }

    /// Scans allocated frame runs starting from `*cursor` (relative frame
    /// index within this pool's span), appending contiguous `[start, end)`
    /// direct-map byte ranges into `out` without allocating.
    ///
    /// Returns `true` when more frames remain past `*cursor`.
    pub(super) fn scan_allocated_runs<const N: usize>(
        &self,
        cursor: &mut usize,
        out: &mut ArrayVec<Range<usize>, N>,
    ) -> bool {
        let mut frame = *cursor;
        let total = self.span_frames;
        while frame < total && !out.is_full() {
            // Skip zero words in bulk.
            let word_idx = frame / BITS_PER_WORD;
            let bit_idx = frame % BITS_PER_WORD;
            let shifted = self.allocated_bitmap[word_idx] >> bit_idx;
            if shifted == 0 {
                frame = (word_idx + 1) * BITS_PER_WORD;
                continue;
            }
            frame += shifted.trailing_zeros() as usize;
            if frame >= total {
                break;
            }
            let run_start = frame;
            // Advance across contiguous 1-bits.
            while frame < total {
                let w = frame / BITS_PER_WORD;
                let b = frame % BITS_PER_WORD;
                let inv = (!self.allocated_bitmap[w]) >> b;
                if inv == 0 {
                    frame = ((w + 1) * BITS_PER_WORD).min(total);
                } else {
                    frame = (frame + inv.trailing_zeros() as usize).min(total);
                    break;
                }
            }
            let start_addr = (self.base_frame + run_start) * PhysFrame::SIZE;
            let end_addr = (self.base_frame + frame) * PhysFrame::SIZE;
            out.push(start_addr..end_addr);
        }
        *cursor = frame.min(total);
        *cursor < total
    }

    fn mark_range(&mut self, start_addr: usize, bytes: usize, allocated: bool) {
        let first = start_addr / PhysFrame::SIZE;
        let count = bytes / PhysFrame::SIZE;
        let rel_start = first
            .checked_sub(self.base_frame)
            .expect("frame pool address precedes pool base");
        let rel_end = rel_start + count;
        assert!(
            rel_end <= self.span_frames,
            "frame pool range exceeds pool span"
        );
        let mut idx = rel_start;
        while idx < rel_end {
            let word_idx = idx / BITS_PER_WORD;
            let bit_idx = idx % BITS_PER_WORD;
            let remaining = rel_end - idx;
            let take = remaining.min(BITS_PER_WORD - bit_idx);
            let mask = if take == BITS_PER_WORD {
                u64::MAX
            } else {
                ((1_u64 << take) - 1) << bit_idx
            };
            if allocated {
                self.allocated_bitmap[word_idx] |= mask;
            } else {
                self.allocated_bitmap[word_idx] &= !mask;
            }
            idx += take;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::alloc::{alloc_zeroed, dealloc};
    use alloc::collections::BTreeSet;
    use alloc::vec::Vec;
    use core::alloc::Layout;
    use frame_alloc::AllocatorStats;

    struct Backing {
        ptr: NonNull<u8>,
        layout: Layout,
    }

    impl Backing {
        fn new(bytes: usize) -> Self {
            let layout = Layout::from_size_align(bytes, bytes).expect("test pool layout");
            // SAFETY: `bytes` is a non-zero power-of-two test backing size.
            let raw = unsafe { alloc_zeroed(layout) };
            let ptr = NonNull::new(raw).expect("test pool backing");
            Self { ptr, layout }
        }

        fn start(&self) -> usize {
            self.ptr.as_ptr().expose_provenance()
        }

        fn range(&self) -> (usize, usize) {
            (self.start(), self.start() + self.layout.size())
        }
    }

    impl Drop for Backing {
        fn drop(&mut self) {
            // SAFETY: `self.ptr` was allocated with `alloc_zeroed(self.layout)`
            // in `Backing::new` and is freed once here.
            unsafe { dealloc(self.ptr.as_ptr(), self.layout) };
        }
    }

    #[test]
    fn metadata_and_holes_never_become_payload_frames() {
        let backing = Backing::new(2 * 1024 * 1024);
        let start = backing.start();
        let hole_start = start + 200 * PhysFrame::SIZE;
        let hole_end = hole_start + 4 * PhysFrame::SIZE;
        let mut pool = FramePool::new();
        pool.initialize(&[(hole_end, backing.range().1), (start, hole_start)]);
        let metadata = pool.allocated_bytes;
        assert!(metadata > 0);
        assert_eq!(
            pool.total_bytes,
            backing.layout.size() - 4 * PhysFrame::SIZE
        );
        let available = pool.total_bytes - metadata;
        let mut frames = Vec::new();
        let mut addresses = BTreeSet::new();
        while let Ok(ptr) = pool.allocate(PhysFrame::SIZE) {
            let address = ptr.as_ptr().expose_provenance();
            assert!(address >= start + metadata && address < backing.range().1);
            assert!(address < hole_start || address >= hole_end);
            assert!(addresses.insert(address), "live frame allocated twice");
            // SAFETY: `ptr` is a freshly allocated, exclusively owned frame of
            // `PhysFrame::SIZE` bytes within `backing`.
            unsafe { ptr.as_ptr().write_bytes(0xa5, PhysFrame::SIZE) };
            frames.push(ptr);
        }
        assert_eq!(frames.len() * PhysFrame::SIZE, available);
        assert_eq!(pool.allocated_bytes, pool.total_bytes);
        for ptr in &frames {
            // SAFETY: `ptr` is a live frame owned by `frames` and was written
            // above over all `PhysFrame::SIZE` bytes.
            let bytes = unsafe { core::slice::from_raw_parts(ptr.as_ptr(), PhysFrame::SIZE) };
            assert!(bytes.iter().all(|byte| *byte == 0xa5));
        }
        for parity in [0, 1] {
            for (index, ptr) in frames.iter().copied().enumerate() {
                if index % 2 == parity {
                    // SAFETY: `ptr` was allocated from `pool` with
                    // `PhysFrame::SIZE` and is deallocated once.
                    unsafe { pool.deallocate(ptr, PhysFrame::SIZE) };
                }
            }
        }
        assert_eq!(pool.allocated_bytes, metadata);
        assert_eq!(pool.allocator.free_bytes(), available);
        let mut cursor = 0;
        let mut scanned = 0;
        loop {
            let mut batch = ArrayVec::<Range<usize>, 16>::new();
            let more = pool.scan_allocated_runs(&mut cursor, &mut batch);
            scanned += batch.iter().map(|r| r.end - r.start).sum::<usize>();
            if !more {
                break;
            }
        }
        assert_eq!(scanned, metadata);
    }

    #[test]
    fn counters_match_bitmap_occupancy_for_aligned_runs() {
        let backing = Backing::new(4 * 1024 * 1024);
        let mut pool = FramePool::new();
        pool.initialize(&[backing.range()]);
        let metadata = pool.allocated_bytes;
        let mut held = Vec::new();
        for shift in 12..=20 {
            let bytes = 1 << shift;
            let ptr = pool.allocate(bytes).expect("aligned run");
            assert_eq!(ptr.as_ptr().addr() % bytes, 0);
            assert_eq!(
                pool.total_bytes - pool.allocated_bytes,
                pool.allocator.free_bytes()
            );
            held.push((ptr, bytes));
        }
        for (ptr, bytes) in held.into_iter().rev() {
            // SAFETY: `ptr` was allocated from `pool` with `bytes` and is
            // deallocated once with no remaining aliases.
            unsafe { pool.deallocate(ptr, bytes) };
            assert_eq!(
                pool.total_bytes - pool.allocated_bytes,
                pool.allocator.free_bytes()
            );
        }
        assert_eq!(pool.allocated_bytes, metadata);
        assert!(pool.allocate(backing.layout.size()).is_err());
        assert_eq!(pool.allocated_bytes, metadata);
    }

    #[test]
    fn small_misaligned_maps_reserve_only_their_bitmap() {
        let backing = Backing::new(256 * 1024);
        let start = backing.start() + PhysFrame::SIZE;
        let mut pool = FramePool::new();
        pool.initialize(&[(start, start + 16 * PhysFrame::SIZE)]);
        assert_eq!(pool.total_bytes, 16 * PhysFrame::SIZE);
        assert_eq!(pool.allocated_bytes, PhysFrame::SIZE);
    }

    #[test]
    #[should_panic(expected = "InvalidUsable")]
    fn overlapping_regions_are_rejected() {
        let backing = Backing::new(256 * 1024);
        let mut pool = FramePool::new();
        pool.initialize(&[backing.range(), backing.range()]);
    }

    #[test]
    #[should_panic(expected = "initialized more than once")]
    fn initialization_cannot_replace_live_ownership() {
        let backing = Backing::new(256 * 1024);
        let mut pool = FramePool::new();
        pool.initialize(&[backing.range()]);
        let _held = pool.allocate(PhysFrame::SIZE).expect("frame");
        pool.initialize(&[backing.range()]);
    }
}
