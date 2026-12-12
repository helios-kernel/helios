#![no_std]
#![deny(
    unsafe_op_in_unsafe_fn,
    clippy::undocumented_unsafe_blocks,
    clippy::multiple_unsafe_ops_per_block,
    clippy::missing_safety_doc,
    clippy::borrow_as_ptr,
    clippy::ptr_as_ptr,
    clippy::cast_ptr_alignment,
    clippy::transmute_ptr_to_ptr
)]
//! Fixed-capacity chunked slab storage with an inline first chunk and lazily
//! materialized heap chunks.
//!
//! Unoccupied slots stay uninitialized in [`MaybeUninit<T>`] so creating the
//! slab or materializing a chunk does not zero-initialize or construct `None`
//! sentinels across every slot.

extern crate alloc;
#[cfg(test)]
extern crate std;

use alloc::boxed::Box;
use core::fmt;
use core::mem::{MaybeUninit, needs_drop};

/// Fixed-capacity slab storing up to `CHUNK_SLOTS * (1 + HEAP_CHUNKS)` items
/// across one inline chunk and `HEAP_CHUNKS` lazily allocated heap chunks.
///
/// Each chunk holds `CHUNK_SLOTS` (`1..=64`) elements tracked by a `u64`
/// occupancy bitmask. Slots remain uninitialized until [`Self::insert_at`]
/// writes them, and only occupied slots are visited by [`Clone`] and [`Drop`].
pub struct ChunkedSlab<T, const CHUNK_SLOTS: usize, const HEAP_CHUNKS: usize> {
    inline_slots: [MaybeUninit<T>; CHUNK_SLOTS],
    inline_occupied: u64,
    heap_slots: [Option<Box<[MaybeUninit<T>]>>; HEAP_CHUNKS],
    heap_occupied: [u64; HEAP_CHUNKS],
    occupied_count: usize,
}

impl<T, const CHUNK_SLOTS: usize, const HEAP_CHUNKS: usize>
    ChunkedSlab<T, CHUNK_SLOTS, HEAP_CHUNKS>
{
    /// Creates an empty slab with no heap allocations.
    pub const fn new() -> Self {
        const {
            assert!(
                CHUNK_SLOTS > 0 && CHUNK_SLOTS <= u64::BITS as usize,
                "CHUNK_SLOTS must be in 1..=64"
            );
            assert!(
                HEAP_CHUNKS < (usize::MAX / CHUNK_SLOTS),
                "ChunkedSlab capacity overflows usize"
            );
        }
        Self {
            inline_slots: [const { MaybeUninit::uninit() }; CHUNK_SLOTS],
            inline_occupied: 0,
            heap_slots: [const { None }; HEAP_CHUNKS],
            heap_occupied: [0; HEAP_CHUNKS],
            occupied_count: 0,
        }
    }

    /// Maximum number of slots this slab can hold.
    pub const fn capacity() -> usize {
        CHUNK_SLOTS * (1 + HEAP_CHUNKS)
    }

    /// Number of currently occupied slots.
    pub const fn len(&self) -> usize {
        self.occupied_count
    }

    /// Returns `true` when no slot is occupied.
    pub const fn is_empty(&self) -> bool {
        self.occupied_count == 0
    }

    /// Returns `true` when `index` is within bounds and currently occupied.
    pub fn contains(&self, index: usize) -> bool {
        let Some((chunk, slot)) = self.locate(index) else {
            return false;
        };
        let bit = 1u64 << slot;
        match chunk {
            0 => (self.inline_occupied & bit) != 0,
            heap => (self.heap_occupied[heap - 1] & bit) != 0,
        }
    }

    /// Returns a shared reference to the item at `index`, if occupied.
    pub fn get(&self, index: usize) -> Option<&T> {
        let (chunk, slot) = self.locate(index)?;
        let bit = 1u64 << slot;
        if chunk == 0 {
            if (self.inline_occupied & bit) == 0 {
                return None;
            }
            // SAFETY: `(self.inline_occupied & bit) != 0` proves `inline_slots[slot]`
            // was initialized by `insert_at` and has not been removed or dropped.
            return Some(unsafe { self.inline_slots[slot].assume_init_ref() });
        }
        let heap_chunk = chunk - 1;
        if (self.heap_occupied[heap_chunk] & bit) == 0 {
            return None;
        }
        let slots = self.heap_slots[heap_chunk]
            .as_deref()
            .expect("occupied heap chunk must be materialized");
        // SAFETY: `(self.heap_occupied[heap_chunk] & bit) != 0` proves `slots[slot]`
        // was initialized by `insert_at` and has not been removed or dropped.
        Some(unsafe { slots[slot].assume_init_ref() })
    }

    /// Returns a mutable reference to the item at `index`, if occupied.
    pub fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        let (chunk, slot) = self.locate(index)?;
        let bit = 1u64 << slot;
        if chunk == 0 {
            if (self.inline_occupied & bit) == 0 {
                return None;
            }
            // SAFETY: `(self.inline_occupied & bit) != 0` proves `inline_slots[slot]`
            // was initialized by `insert_at` and has not been removed or dropped.
            return Some(unsafe { self.inline_slots[slot].assume_init_mut() });
        }
        let heap_chunk = chunk - 1;
        if (self.heap_occupied[heap_chunk] & bit) == 0 {
            return None;
        }
        let slots = self.heap_slots[heap_chunk]
            .as_deref_mut()
            .expect("occupied heap chunk must be materialized");
        // SAFETY: `(self.heap_occupied[heap_chunk] & bit) != 0` proves `slots[slot]`
        // was initialized by `insert_at` and has not been removed or dropped.
        Some(unsafe { slots[slot].assume_init_mut() })
    }

    /// Inserts `value` at `index`, lazily allocating its heap chunk if needed.
    ///
    /// # Panics
    ///
    /// Panics if `index >= Self::capacity()` or if `index` is already occupied.
    pub fn insert_at(&mut self, index: usize, value: T) {
        let Some((chunk, slot)) = self.locate(index) else {
            panic!(
                "chunked slab index {index} exceeds capacity {}",
                Self::capacity()
            );
        };
        let bit = 1u64 << slot;
        if chunk == 0 {
            assert!(
                (self.inline_occupied & bit) == 0,
                "chunked slab slot {index} is already occupied"
            );
            self.inline_slots[slot].write(value);
            self.inline_occupied |= bit;
            self.occupied_count += 1;
            return;
        }
        let heap_chunk = chunk - 1;
        assert!(
            (self.heap_occupied[heap_chunk] & bit) == 0,
            "chunked slab slot {index} is already occupied"
        );
        let slots = self.heap_slots[heap_chunk]
            .get_or_insert_with(|| Box::<[T]>::new_uninit_slice(CHUNK_SLOTS));
        slots[slot].write(value);
        self.heap_occupied[heap_chunk] |= bit;
        self.occupied_count += 1;
    }

    /// Removes and returns the item at `index`, leaving its slot uninitialized.
    pub fn remove(&mut self, index: usize) -> Option<T> {
        let (chunk, slot) = self.locate(index)?;
        let bit = 1u64 << slot;
        if chunk == 0 {
            if (self.inline_occupied & bit) == 0 {
                return None;
            }
            self.inline_occupied &= !bit;
            self.occupied_count -= 1;
            // SAFETY: `bit` was set in `self.inline_occupied` so `inline_slots[slot]`
            // holds an initialized `T`; clearing the bit first prevents double-drop.
            return Some(unsafe { self.inline_slots[slot].assume_init_read() });
        }
        let heap_chunk = chunk - 1;
        if (self.heap_occupied[heap_chunk] & bit) == 0 {
            return None;
        }
        self.heap_occupied[heap_chunk] &= !bit;
        self.occupied_count -= 1;
        let slots = self.heap_slots[heap_chunk]
            .as_deref_mut()
            .expect("occupied heap chunk must be materialized");
        // SAFETY: `bit` was set in `self.heap_occupied[heap_chunk]` so `slots[slot]`
        // holds an initialized `T`; clearing the bit first prevents double-drop.
        Some(unsafe { slots[slot].assume_init_read() })
    }

    const fn locate(&self, index: usize) -> Option<(usize, usize)> {
        if index >= Self::capacity() {
            return None;
        }
        Some((index / CHUNK_SLOTS, index % CHUNK_SLOTS))
    }
}

fn drop_chunk_slots<T>(
    slots: &mut [MaybeUninit<T>],
    occupied: &mut u64,
    occupied_count: &mut usize,
) {
    while *occupied != 0 {
        let slot = occupied.trailing_zeros() as usize;
        *occupied &= !(1u64 << slot);
        *occupied_count -= 1;
        // SAFETY: `slot` had its bit set in `occupied`, so `slots[slot]` is
        // initialized; clearing the bit first ensures a panicking `T::drop`
        // cannot drop the same slot a second time during unwind.
        unsafe {
            slots[slot].assume_init_drop();
        }
    }
}

impl<T, const CHUNK_SLOTS: usize, const HEAP_CHUNKS: usize> Default
    for ChunkedSlab<T, CHUNK_SLOTS, HEAP_CHUNKS>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const CHUNK_SLOTS: usize, const HEAP_CHUNKS: usize> Clone
    for ChunkedSlab<T, CHUNK_SLOTS, HEAP_CHUNKS>
where
    T: Clone,
{
    fn clone(&self) -> Self {
        let mut cloned = Self::new();
        if self.occupied_count == 0 {
            return cloned;
        }

        let mut inline_mask = self.inline_occupied;
        while inline_mask != 0 {
            let slot = inline_mask.trailing_zeros() as usize;
            inline_mask &= !(1u64 << slot);
            // SAFETY: `slot` had its bit set in `self.inline_occupied`, so
            // `self.inline_slots[slot]` holds an initialized `T`.
            let value = unsafe { self.inline_slots[slot].assume_init_ref() }.clone();
            cloned.inline_slots[slot].write(value);
            cloned.inline_occupied |= 1u64 << slot;
            cloned.occupied_count += 1;
        }

        if cloned.occupied_count == self.occupied_count {
            return cloned;
        }

        for heap_chunk in 0..HEAP_CHUNKS {
            let mut mask = self.heap_occupied[heap_chunk];
            if mask == 0 {
                continue;
            }
            let src_slots = self.heap_slots[heap_chunk]
                .as_deref()
                .expect("occupied heap chunk must be materialized");
            let dst_slots = cloned.heap_slots[heap_chunk]
                .get_or_insert_with(|| Box::<[T]>::new_uninit_slice(CHUNK_SLOTS));
            while mask != 0 {
                let slot = mask.trailing_zeros() as usize;
                mask &= !(1u64 << slot);
                // SAFETY: `slot` had its bit set in `self.heap_occupied[heap_chunk]`,
                // so `src_slots[slot]` holds an initialized `T`.
                let value = unsafe { src_slots[slot].assume_init_ref() }.clone();
                dst_slots[slot].write(value);
                cloned.heap_occupied[heap_chunk] |= 1u64 << slot;
                cloned.occupied_count += 1;
            }
            if cloned.occupied_count == self.occupied_count {
                break;
            }
        }

        cloned
    }
}

impl<T, const CHUNK_SLOTS: usize, const HEAP_CHUNKS: usize> Drop
    for ChunkedSlab<T, CHUNK_SLOTS, HEAP_CHUNKS>
{
    fn drop(&mut self) {
        if !needs_drop::<T>() || self.occupied_count == 0 {
            return;
        }
        drop_chunk_slots(
            &mut self.inline_slots,
            &mut self.inline_occupied,
            &mut self.occupied_count,
        );
        if self.occupied_count == 0 {
            return;
        }
        for heap_chunk in 0..HEAP_CHUNKS {
            if self.heap_occupied[heap_chunk] == 0 {
                continue;
            }
            let slots = self.heap_slots[heap_chunk]
                .as_deref_mut()
                .expect("occupied heap chunk must be materialized");
            drop_chunk_slots(
                slots,
                &mut self.heap_occupied[heap_chunk],
                &mut self.occupied_count,
            );
            if self.occupied_count == 0 {
                return;
            }
        }
    }
}

impl<T, const CHUNK_SLOTS: usize, const HEAP_CHUNKS: usize> fmt::Debug
    for ChunkedSlab<T, CHUNK_SLOTS, HEAP_CHUNKS>
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ChunkedSlab")
            .field("capacity", &Self::capacity())
            .field("len", &self.occupied_count)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use super::ChunkedSlab;

    #[derive(Debug)]
    struct DropTracked {
        id: usize,
        drops: Arc<AtomicUsize>,
        clone_fail_at: Option<usize>,
        clones_seen: Arc<AtomicUsize>,
    }

    impl DropTracked {
        fn new(id: usize, drops: Arc<AtomicUsize>) -> Self {
            Self {
                id,
                drops,
                clone_fail_at: None,
                clones_seen: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    impl Clone for DropTracked {
        fn clone(&self) -> Self {
            let count = self.clones_seen.fetch_add(1, Ordering::Relaxed) + 1;
            if self.clone_fail_at == Some(count) {
                panic!("intentional clone failure");
            }
            Self {
                id: self.id,
                drops: Arc::clone(&self.drops),
                clone_fail_at: self.clone_fail_at,
                clones_seen: Arc::clone(&self.clones_seen),
            }
        }
    }

    impl Drop for DropTracked {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    struct ZstDrop(Arc<AtomicUsize>);

    impl Clone for ZstDrop {
        fn clone(&self) -> Self {
            Self(Arc::clone(&self.0))
        }
    }

    impl Drop for ZstDrop {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn insert_get_mutate_remove_across_inline_and_heap_chunks() {
        let drops = Arc::new(AtomicUsize::new(0));
        {
            let mut slab = ChunkedSlab::<DropTracked, 4, 3>::new();
            assert_eq!(ChunkedSlab::<DropTracked, 4, 3>::capacity(), 16);
            assert!(slab.is_empty());
            assert_eq!(slab.len(), 0);
            assert!(!slab.contains(0));
            assert!(slab.get(0).is_none());
            assert!(slab.get(16).is_none());
            assert!(slab.remove(16).is_none());

            // Inline chunk (0..4) and sparse heap chunks (4..16).
            for idx in [0, 3, 4, 7, 12, 15] {
                slab.insert_at(idx, DropTracked::new(idx * 10, Arc::clone(&drops)));
                assert!(slab.contains(idx));
            }
            assert_eq!(slab.len(), 6);
            assert!(!slab.is_empty());

            for idx in [0, 3, 4, 7, 12, 15] {
                assert_eq!(slab.get(idx).unwrap().id, idx * 10);
                slab.get_mut(idx).unwrap().id += 1;
                assert_eq!(slab.get(idx).unwrap().id, idx * 10 + 1);
            }
            assert!(slab.get(1).is_none());
            assert!(slab.get(8).is_none());
            assert!(slab.get_mut(8).is_none());
            assert!(slab.remove(8).is_none());

            let removed = slab.remove(4).expect("slot 4 should be occupied");
            assert_eq!(removed.id, 41);
            drop(removed);
            assert_eq!(drops.load(Ordering::Relaxed), 1);
            assert!(!slab.contains(4));
            assert!(slab.get(4).is_none());
            assert_eq!(slab.len(), 5);

            // Reinsert into freed slot 4.
            slab.insert_at(4, DropTracked::new(400, Arc::clone(&drops)));
            assert_eq!(slab.get(4).unwrap().id, 400);
            assert_eq!(slab.len(), 6);
        }
        assert_eq!(drops.load(Ordering::Relaxed), 7);
    }

    #[test]
    fn clone_isolates_inline_and_heap_slots_and_drops_cleanly() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut slab = ChunkedSlab::<(String, DropTracked), 4, 2>::new();
        slab.insert_at(
            1,
            (
                String::from("inline"),
                DropTracked::new(1, Arc::clone(&drops)),
            ),
        );
        slab.insert_at(
            9,
            (
                String::from("heap"),
                DropTracked::new(9, Arc::clone(&drops)),
            ),
        );

        let mut cloned = slab.clone();
        assert_eq!(cloned.len(), 2);
        cloned.get_mut(1).unwrap().0.push_str("-mut");
        assert_eq!(slab.get(1).unwrap().0, "inline");
        assert_eq!(cloned.get(1).unwrap().0, "inline-mut");

        let removed = cloned.remove(9).unwrap();
        assert_eq!(removed.0, "heap");
        drop(removed);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert!(slab.contains(9));

        drop(cloned);
        assert_eq!(drops.load(Ordering::Relaxed), 2);

        drop(slab);
        assert_eq!(drops.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn empty_and_zst_and_inline_only_configurations() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut inline_only = ChunkedSlab::<ZstDrop, 64, 0>::new();
        assert_eq!(ChunkedSlab::<ZstDrop, 64, 0>::capacity(), 64);
        inline_only.insert_at(0, ZstDrop(Arc::clone(&drops)));
        inline_only.insert_at(63, ZstDrop(Arc::clone(&drops)));
        assert_eq!(inline_only.len(), 2);
        let cloned = inline_only.clone();
        assert_eq!(cloned.len(), 2);
        assert!(inline_only.get(64).is_none());
        drop(cloned);
        assert_eq!(drops.load(Ordering::Relaxed), 2);
        drop(inline_only);
        assert_eq!(drops.load(Ordering::Relaxed), 4);

        let empty_slab: ChunkedSlab<Vec<u8>, 8, 4> = ChunkedSlab::default();
        let empty_clone = empty_slab.clone();
        assert!(empty_clone.is_empty());
    }

    #[test]
    #[should_panic(expected = "exceeds capacity")]
    fn insert_out_of_bounds_panics() {
        let mut slab = ChunkedSlab::<u32, 4, 1>::new();
        slab.insert_at(8, 1);
    }

    #[test]
    #[should_panic(expected = "already occupied")]
    fn insert_occupied_inline_panics() {
        let mut slab = ChunkedSlab::<u32, 4, 1>::new();
        slab.insert_at(2, 10);
        slab.insert_at(2, 20);
    }

    #[test]
    #[should_panic(expected = "already occupied")]
    fn insert_occupied_heap_panics() {
        let mut slab = ChunkedSlab::<u32, 4, 1>::new();
        slab.insert_at(5, 10);
        slab.insert_at(5, 20);
    }

    #[test]
    fn miri_stress_sparse_and_dense_operations() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut slab = ChunkedSlab::<DropTracked, 8, 7>::new();
        let cap = ChunkedSlab::<DropTracked, 8, 7>::capacity();
        let count = if cfg!(miri) { 16 } else { cap };
        for i in 0..count {
            slab.insert_at(i, DropTracked::new(i, Arc::clone(&drops)));
        }
        assert_eq!(slab.len(), count);
        for i in (0..count).step_by(2) {
            let item = slab.remove(i).unwrap();
            assert_eq!(item.id, i);
        }
        assert_eq!(drops.load(Ordering::Relaxed), count.div_ceil(2));
        let cloned = slab.clone();
        assert_eq!(cloned.len(), count / 2);
        drop(cloned);
        drop(slab);
        assert_eq!(
            drops.load(Ordering::Relaxed),
            count.div_ceil(2) + 2 * (count / 2)
        );
    }

    #[cfg(panic = "unwind")]
    #[test]
    fn clone_panic_drops_already_cloned_slots_without_leaking() {
        let drops = Arc::new(AtomicUsize::new(0));
        let clones_seen = Arc::new(AtomicUsize::new(0));
        let mut slab = ChunkedSlab::<DropTracked, 4, 2>::new();
        for (idx, fail_at) in [(0, None), (2, None), (5, Some(3)), (9, None)] {
            slab.insert_at(
                idx,
                DropTracked {
                    id: idx,
                    drops: Arc::clone(&drops),
                    clone_fail_at: fail_at,
                    clones_seen: Arc::clone(&clones_seen),
                },
            );
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| slab.clone()));
        assert!(result.is_err());
        // 2 slots cloned before the 3rd panicked; both must have been dropped during unwind.
        assert_eq!(drops.load(Ordering::Relaxed), 2);
        drop(slab);
        assert_eq!(drops.load(Ordering::Relaxed), 6);
    }
}
