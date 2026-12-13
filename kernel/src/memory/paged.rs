//! Kernel adapter binding [`helios_paged_bytes`] to [`UserMemoryPool`].
//!
//! [`PagedBytes`] holds bytes on a guest's behalf in a radix tree whose
//! data pages and index nodes are all user-pool frames, so the kernel heap
//! holds the header and nothing that grows with the length.
//!
//! # Concurrency
//!
//! Frame allocation and release go through the user pool: its per-processor
//! frame slab, then its interrupt-masking lock. The lock order is the
//! owner's lock, then the pool's, and the pool never calls into a store.
//! Frames are released on the processor that drops them
//! ([`current_processor`]), which a drop path may always ask.

use core::alloc::Layout;
use core::ptr::NonNull;

use helios_hal::cpu::current_processor;
use helios_paged_bytes::{FramePool, PAGE_SIZE};

use super::UserMemoryPool;
use crate::ProgramOutOfMemory;

const FRAME_LAYOUT: Layout = match Layout::from_size_align(PAGE_SIZE, PAGE_SIZE) {
    Ok(layout) => layout,
    Err(_) => panic!("a frame is a valid layout"),
};

// SAFETY: `UserMemoryPool::allocate_uninit_on` with `FRAME_LAYOUT` returns an
// exclusively owned `PAGE_SIZE`-byte, `PAGE_SIZE`-aligned allocation that
// remains valid until returned via `deallocate_bytes_on` with the same layout
// from any processor. `same_pool` compares pool identity by address.
unsafe impl FramePool for UserMemoryPool {
    type Error = ProgramOutOfMemory;

    fn allocate_frame(&self) -> Result<NonNull<u8>, Self::Error> {
        self.allocate_uninit_on(current_processor(), FRAME_LAYOUT)
            .map(|(ptr, _)| ptr)
    }

    unsafe fn deallocate_frame(&self, frame: NonNull<u8>) {
        self.deallocate_bytes_on(current_processor(), frame, FRAME_LAYOUT);
    }

    fn same_pool(&self, other: &Self) -> bool {
        core::ptr::eq(self, other)
    }
}

/// The user pool could not supply the frames a mutation needs.
pub type FrameShortage = helios_paged_bytes::FrameShortage<ProgramOutOfMemory>;
/// Frames taken from [`UserMemoryPool`] ahead of a [`PagedBytes`] mutation.
pub type FrameReservation = helios_paged_bytes::FrameReservation<&'static UserMemoryPool>;
/// Detached [`PagedBytes`] subtrees awaiting batched release to [`UserMemoryPool`].
pub type DetachedPages = helios_paged_bytes::DetachedPages<&'static UserMemoryPool>;
/// Sparse byte store backed by [`UserMemoryPool`] frames.
pub type PagedBytes = helios_paged_bytes::PagedBytes<&'static UserMemoryPool>;

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::boxed::Box;
    use alloc::vec;

    use super::*;

    fn pool(frames: usize) -> &'static UserMemoryPool {
        let bytes = frames * PAGE_SIZE;
        let layout = Layout::from_size_align(bytes, PAGE_SIZE).expect("pool layout");
        // SAFETY: a non-zero layout.
        let start = unsafe { alloc::alloc::alloc(layout) };
        assert!(!start.is_null(), "host allocation for the test pool failed");
        // SAFETY: `bytes` bytes just allocated.
        unsafe { start.write_bytes(0xAA, bytes) };
        Box::leak(Box::new(UserMemoryPool::single_node(
            1,
            &[(start as usize, start as usize + bytes)],
        )))
    }

    #[test]
    fn user_memory_pool_round_trips_frames_and_returns_to_baseline() {
        let pool = pool(64);
        let before = pool.stats().allocated_bytes;

        let mut store = PagedBytes::new(pool);
        let at = PAGE_SIZE as u64 * 2 + 17;
        let payload = vec![0x5a; PAGE_SIZE + 33];
        let needed = store.frames_to_commit(at..at + payload.len() as u64);
        let mut frames = FrameReservation::take(pool, needed).expect("frames");
        let mut rest = payload.as_slice();
        store.write(at, payload.len(), &mut frames, |run| {
            let (head, tail) = rest.split_at(run.len());
            run.copy_from_slice(head);
            rest = tail;
        });
        assert_eq!(frames.available(), 0);
        assert_eq!(
            pool.stats().allocated_bytes - before,
            store.frames() as usize * PAGE_SIZE
        );

        let mut out = vec![0u8; payload.len()];
        assert_eq!(store.read(at, &mut out), payload.len());
        assert_eq!(out, payload);

        let detached = store.set_len(0);
        drop(detached);
        drop(store);
        assert_eq!(pool.stats().allocated_bytes, before);
    }
}
