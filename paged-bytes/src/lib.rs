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

//! A sparse byte store over fixed-size frames.
//!
//! [`PagedBytes`] holds bytes in a 512-way radix tree whose data pages and
//! index nodes are all [`PAGE_SIZE`]-byte frames from a caller-supplied
//! [`FramePool`], so the header holds nothing that grows with the length.
//! Holes cost nothing: a length can be set to any `u64` without committing a
//! frame, reads of a hole return zeros (or the matching bytes of an optional
//! read-only backing), and a write commits only the pages it touches plus the
//! index nodes on the way to them.
//!
//! # Concurrency
//!
//! - A [`PagedBytes`] has no lock of its own. Every mutation takes
//!   `&mut self`, so an owner synchronises writes externally. A store nobody
//!   mutates is read by any number of processors through `&self` with no
//!   synchronisation: reads walk the tree and copy, and write nothing. That is
//!   why `PagedBytes<P>` is `Send` when `P: Send` and `Sync` when `P: Sync`.
//! - A [`FrameReservation`] is owned by one task. It takes its frames from
//!   the pool before the store is touched, so refusal is reported with the
//!   store unchanged, and whatever is left over goes back on drop.
//! - A [`DetachedPages`] subtree is owned by one task and shares nothing with
//!   the store it came from: truncating takes the subtrees out under the
//!   owner's lock (at most `511 * height` roots, a bound set by the tree's
//!   height and not its size), and the owner frees them after releasing it, in
//!   batches an async caller can yield between.

extern crate alloc;
#[cfg(test)]
extern crate std;

use alloc::vec::Vec;
use core::ops::Range;
use core::ptr::NonNull;

use bytes::Bytes;
use helios_hal::pmm::PhysFrame;
use thiserror::Error;

/// Bytes in a data page, which is one pool frame.
pub const PAGE_SIZE: usize = PhysFrame::SIZE;
/// `log2(PAGE_SIZE)`.
const PAGE_SHIFT: u32 = PAGE_SIZE.trailing_zeros();
/// Children of an index node: one frame of 8-byte entries.
const FANOUT: usize = PAGE_SIZE / size_of::<Option<Frame>>();
/// `log2(FANOUT)`.
const FANOUT_SHIFT: u32 = FANOUT.trailing_zeros();

const _: () = {
    assert!(PAGE_SIZE.is_power_of_two(), "a frame is a power of two");
    assert!(
        size_of::<Option<Frame>>() == size_of::<usize>(),
        "an absent child must be one zero word"
    );
    assert!(FANOUT == 512, "the page store is a 512-way radix tree");
    assert!(
        align_of::<AlignedPage>() == PAGE_SIZE,
        "AlignedPage matches PAGE_SIZE alignment"
    );
    assert!(
        size_of::<AlignedPage>() == PAGE_SIZE,
        "AlignedPage matches PAGE_SIZE size"
    );
    assert!(
        size_of::<Node>() == PAGE_SIZE,
        "an index node occupies exactly one frame"
    );
    assert!(
        align_of::<Node>() <= align_of::<AlignedPage>(),
        "AlignedPage satisfies Node alignment"
    );
    assert!(
        align_of::<Option<Frame>>() <= align_of::<AlignedPage>(),
        "AlignedPage satisfies link-word alignment"
    );
};

/// Backing frame allocator for [`PagedBytes`], [`FrameReservation`], and
/// [`DetachedPages`].
///
/// # Safety
///
/// Implementations must uphold all of the following invariants:
///
/// 1. Every pointer returned by [`Self::allocate_frame`] must point to an
///    exclusively owned, readable and writable allocation of at least
///    [`PAGE_SIZE`] bytes, aligned to at least [`PAGE_SIZE`] bytes.
/// 2. That allocation must remain valid and unaliased until passed back to
///    [`Self::deallocate_frame`] on this pool or any handle for which
///    [`Self::same_pool`] returns `true`.
/// 3. If `a.same_pool(b)` returns `true`, frames allocated from `a` must be
///    valid to deallocate through `b` (and vice versa). Clones of a handle
///    must compare equal under [`Self::same_pool`].
/// 4. [`Self::deallocate_frame`] must accept any pointer previously returned
///    by [`Self::allocate_frame`] on a matching pool exactly once.
pub unsafe trait FramePool {
    /// Error returned when the pool cannot supply a frame.
    type Error;

    /// Allocates one uninitialised [`PAGE_SIZE`]-byte, [`PAGE_SIZE`]-aligned
    /// frame.
    fn allocate_frame(&self) -> Result<NonNull<u8>, Self::Error>;

    /// Returns a frame previously obtained from [`Self::allocate_frame`] to
    /// the pool.
    ///
    /// # Safety
    ///
    /// - `frame` must have been returned by [`Self::allocate_frame`] on this
    ///   pool (or one for which [`Self::same_pool`] returns `true`) and must
    ///   not have been deallocated already.
    /// - No references or pointers derived from `frame` may be used after
    ///   this call.
    unsafe fn deallocate_frame(&self, frame: NonNull<u8>);

    /// Reports whether `self` and `other` address the same underlying pool,
    /// so frames allocated from one may be deallocated through the other.
    fn same_pool(&self, other: &Self) -> bool;
}

// SAFETY: forwarding through a shared reference preserves every `FramePool`
// invariant, and any two `&P` values for which `(**self).same_pool(*other)`
// holds address the same underlying pool.
unsafe impl<P: FramePool + ?Sized> FramePool for &P {
    type Error = P::Error;

    fn allocate_frame(&self) -> Result<NonNull<u8>, Self::Error> {
        (**self).allocate_frame()
    }

    unsafe fn deallocate_frame(&self, frame: NonNull<u8>) {
        // SAFETY: caller upholds `FramePool::deallocate_frame`.
        unsafe { (**self).deallocate_frame(frame) };
    }

    fn same_pool(&self, other: &Self) -> bool {
        (**self).same_pool(*other)
    }
}

/// A [`PAGE_SIZE`]-aligned, [`PAGE_SIZE`]-byte backing page.
///
/// Holding `NonNull<AlignedPage>` inside [`Frame`] lets every internal cast
/// to [`Node`], `Option<Frame>`, or `[u8; PAGE_SIZE]` narrow alignment rather
/// than widen it.
#[repr(C, align(4096))]
struct AlignedPage([u8; PAGE_SIZE]);

/// One pool frame the store owns.
///
/// `#[repr(transparent)]` guarantees that `Option<Frame>` has the exact
/// representation of `Option<NonNull<AlignedPage>>`, where `None` is the
/// all-zero word, so a zeroed frame is an index node with no children.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct Frame(NonNull<AlignedPage>);

/// An index node: the children of one subtree, absent ones `None`.
type Node = [Option<Frame>; FANOUT];

impl Frame {
    /// Wraps a raw frame pointer returned by [`FramePool::allocate_frame`].
    ///
    /// Panics if `ptr` is not aligned to [`PAGE_SIZE`].
    fn from_raw(ptr: NonNull<u8>) -> Self {
        assert_eq!(
            ptr.addr().get() & (PAGE_SIZE - 1),
            0,
            "FramePool returned a frame pointer that is not {PAGE_SIZE}-byte aligned"
        );
        Self(ptr.cast::<AlignedPage>())
    }

    fn into_raw(self) -> NonNull<u8> {
        self.0.cast::<u8>()
    }

    /// # Safety
    ///
    /// The frame must be an initialised index node, and nothing may write to
    /// it while the returned reference lives.
    unsafe fn node<'a>(self) -> &'a Node {
        // SAFETY: `self.0` is `PAGE_SIZE`-aligned and `PAGE_SIZE` bytes long,
        // which matches `Node`, and the caller guarantees initialisation and
        // shared-read aliasing.
        unsafe { self.0.cast::<Node>().as_ref() }
    }

    /// # Safety
    ///
    /// The frame must be an initialised index node, and nothing else may
    /// access it while the returned reference lives.
    unsafe fn node_mut<'a>(self) -> &'a mut Node {
        // SAFETY: as `node`, with exclusive access guaranteed by the caller.
        unsafe { self.0.cast::<Node>().as_mut() }
    }

    /// # Safety
    ///
    /// The frame must be an initialised data page, and nothing may write to
    /// it while the returned reference lives.
    unsafe fn data<'a>(self) -> &'a [u8; PAGE_SIZE] {
        // SAFETY: `self.0` is `PAGE_SIZE` bytes long, and the caller
        // guarantees it is initialised data with shared-read aliasing.
        unsafe { self.0.cast::<[u8; PAGE_SIZE]>().as_ref() }
    }

    /// # Safety
    ///
    /// The frame must be an initialised data page, and nothing else may
    /// access it while the returned reference lives.
    unsafe fn data_mut<'a>(self) -> &'a mut [u8; PAGE_SIZE] {
        // SAFETY: as `data`, with exclusive access guaranteed by the caller.
        unsafe { self.0.cast::<[u8; PAGE_SIZE]>().as_mut() }
    }

    /// Zeroes all [`PAGE_SIZE`] bytes of the frame.
    ///
    /// # Safety
    ///
    /// The caller must hold exclusive access to this frame (no active
    /// references to it).
    unsafe fn zero(self) {
        // SAFETY: `self.0` is exclusively owned and `PAGE_SIZE` bytes long.
        unsafe { self.into_raw().as_ptr().write_bytes(0, PAGE_SIZE) };
    }

    /// Writes `next` into the first word of an uninitialised reservation
    /// frame.
    ///
    /// # Safety
    ///
    /// The caller must hold exclusive access to this frame.
    unsafe fn write_link(self, next: Option<Frame>) {
        // SAFETY: `self.0` is `PAGE_SIZE`-aligned (>= `align_of::<Option<Frame>>()`),
        // at least `PAGE_SIZE` bytes long, and exclusively owned by the caller.
        unsafe { self.0.cast::<Option<Frame>>().as_ptr().write(next) };
    }

    /// Reads the link word previously written by [`Self::write_link`].
    ///
    /// # Safety
    ///
    /// The caller must hold exclusive access to this frame, and its first word
    /// must have been initialised by [`Self::write_link`].
    unsafe fn read_link(self) -> Option<Frame> {
        // SAFETY: `self.0` is aligned and initialised at its first word by `write_link`.
        unsafe { self.0.cast::<Option<Frame>>().as_ptr().read() }
    }
}

/// # Safety
///
/// `frame` must have been allocated from `pool` (or a matching pool) and must
/// have no live references or pointers derived from it.
unsafe fn free_frame<P: FramePool>(pool: &P, frame: Frame) {
    // SAFETY: caller upholds `FramePool::deallocate_frame`.
    unsafe { pool.deallocate_frame(frame.into_raw()) };
}

/// Pages one node at `level` covers: a data page is level 0.
const fn pages_covered(level: u8) -> u64 {
    1 << (FANOUT_SHIFT * level as u32)
}

/// The shortest height whose root covers page `last`.
fn height_for(last: u64) -> u8 {
    let mut height = 0;
    while pages_covered(height) <= last {
        height += 1;
    }
    height
}

/// Which child of a node at `level` holds `page`.
fn child_index(page: u64, level: u8) -> usize {
    ((page >> (FANOUT_SHIFT * u32::from(level - 1))) as usize) & (FANOUT - 1)
}

/// The frame pool could not supply the frames a mutation needs.
///
/// Nothing was changed: reservations are taken before the store is
/// touched, and what a failed one had taken is already back in the pool.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("the frame pool could not supply {needed} frames for the page store: {source}")]
pub struct FrameShortage<E> {
    /// Frames the reservation asked for.
    pub needed: u64,
    /// What the pool answered for the frame it refused.
    #[source]
    pub source: E,
}

/// Frames taken from a [`FramePool`] ahead of a mutation.
///
/// Holding the frames first is what lets [`PagedBytes::write`] and
/// [`PagedBytes::commit`] be infallible: the pool is asked once, up front,
/// and the tree is changed only from what was granted. The frames are
/// chained through their own first word, so a reservation costs the heap
/// nothing however many it holds. Their contents are undefined until
/// the store takes one. Whatever the store did not take goes back to the
/// pool when the reservation drops.
pub struct FrameReservation<P: FramePool> {
    pool: P,
    head: Option<Frame>,
    available: u64,
}

// SAFETY: the reservation exclusively owns every frame on its chain, and
// `P: Send` allows returning them to the pool from whichever thread drops it.
unsafe impl<P: FramePool + Send> Send for FrameReservation<P> {}

impl<P: FramePool> FrameReservation<P> {
    /// Takes `frames` frames from `pool`, or none at all.
    pub fn take(pool: P, frames: u64) -> Result<Self, FrameShortage<P::Error>> {
        let mut reservation = Self {
            pool,
            head: None,
            available: 0,
        };
        for _ in 0..frames {
            let ptr = reservation
                .pool
                .allocate_frame()
                .map_err(|source| FrameShortage {
                    needed: frames,
                    source,
                })?;
            reservation.push(Frame::from_raw(ptr));
        }
        Ok(reservation)
    }

    /// Frames still held.
    pub const fn available(&self) -> u64 {
        self.available
    }

    fn push(&mut self, frame: Frame) {
        // SAFETY: `frame` is freshly allocated and exclusively owned by `self`.
        unsafe { frame.write_link(self.head) };
        self.head = Some(frame);
        self.available += 1;
    }

    /// One frame with undefined contents.
    ///
    /// Panics when the reservation is empty: a mutation was given fewer
    /// frames than [`PagedBytes::frames_to_commit`] said it needs.
    fn pop(&mut self) -> Frame {
        let frame = self
            .head
            .expect("the reservation covers PagedBytes::frames_to_commit");
        // SAFETY: `push` wrote the link word of every frame on the chain and
        // `self` holds exclusive ownership.
        self.head = unsafe { frame.read_link() };
        self.available -= 1;
        frame
    }

    fn pop_zeroed(&mut self) -> Frame {
        let frame = self.pop();
        // SAFETY: `frame` was just popped from `self` and is exclusively owned.
        unsafe { frame.zero() };
        frame
    }
}

impl<P: FramePool> Drop for FrameReservation<P> {
    fn drop(&mut self) {
        while self.head.is_some() {
            let frame = self.pop();
            // SAFETY: every frame on the chain came from `self.pool` and has
            // no live references.
            unsafe { free_frame(&self.pool, frame) };
        }
    }
}

/// Subtrees taken out of a [`PagedBytes`] by a shrink, still holding
/// their frames.
///
/// Dropping frees whatever is left. An async caller frees in bounded
/// steps with [`Self::free_batch`] and yields between them, so releasing a
/// large file does not hold a processor.
pub struct DetachedPages<P: FramePool> {
    pool: P,
    /// Subtree roots and their levels. Their number is bounded by the
    /// height of the tree they came from, and by 511 per level, so this is
    /// small however much the subtrees hold.
    pending: Vec<(Frame, u8)>,
    /// Frames still to free.
    frames: u64,
}

// SAFETY: a `DetachedPages` exclusively owns the subtrees it holds, and
// `P: Send` allows returning them to the pool from whichever thread drops it.
unsafe impl<P: FramePool + Send> Send for DetachedPages<P> {}

impl<P: FramePool> DetachedPages<P> {
    const fn new(pool: P) -> Self {
        Self {
            pool,
            pending: Vec::new(),
            frames: 0,
        }
    }

    /// Adds the subtree rooted at `root`, which holds `frames` frames.
    fn push(&mut self, root: Frame, level: u8, frames: u64) {
        self.pending.push((root, level));
        self.frames += frames;
    }

    /// Frames still to free.
    pub const fn frames(&self) -> u64 {
        self.frames
    }

    /// Whether nothing is left to free.
    pub const fn is_empty(&self) -> bool {
        self.frames == 0
    }

    /// Frees at most `max_frames` frames and answers how many it freed.
    pub fn free_batch(&mut self, max_frames: usize) -> usize {
        let mut freed = 0;
        while freed < max_frames {
            let Some((frame, level)) = self.pending.pop() else {
                break;
            };
            if level > 0 {
                // SAFETY: an initialised index node of a subtree nothing else
                // reaches; the shared borrow ends before `free_frame`.
                let node = unsafe { frame.node() };
                self.pending
                    .extend(node.iter().flatten().map(|child| (*child, level - 1)));
            }
            // SAFETY: `frame` was allocated from `self.pool`, popped from
            // `self.pending`, and no reference to it remains live.
            unsafe { free_frame(&self.pool, frame) };
            freed += 1;
        }
        self.frames -= freed as u64;
        freed
    }
}

impl<P: FramePool> Drop for DetachedPages<P> {
    fn drop(&mut self) {
        self.free_batch(usize::MAX);
    }
}

/// Bytes held in [`FramePool`] frames: a sparse radix tree whose data pages
/// and index nodes are all frames, so the heap holds this header and nothing
/// that grows with the length.
///
/// An index node is one frame of 512 children, absent ones empty. Height 0
/// is a single data page and height `h` covers `512^h` pages. The height
/// grows when a write or commit reaches past the covered range, with the
/// old root becoming child 0 of a new one; it never grows on
/// [`Self::set_len`]. Absent pages read as zeros, or as the matching bytes
/// of `base` where the store was made over a read-only backing.
///
/// Mutations take `&mut self` and need frames from a [`FrameReservation`]
/// taken first; see the crate docs for the concurrency contract.
pub struct PagedBytes<P: FramePool> {
    pool: P,
    /// The logical length: what `stat` reports, and where reads stop.
    len: u64,
    /// The index node at `height`, or the single data page at height 0.
    root: Option<Frame>,
    height: u8,
    /// Frames committed, data and index.
    frames: u64,
    /// Read-only backing for absent pages below `base.len()`: a boot file
    /// copied up shares its bytes until a page is written.
    base: Bytes,
}

// SAFETY: the store exclusively owns its frames, mutates only through
// `&mut self`, and has no interior mutability, so a shared reference only
// reads.
unsafe impl<P: FramePool + Send> Send for PagedBytes<P> {}
// SAFETY: see `Send`.
unsafe impl<P: FramePool + Sync> Sync for PagedBytes<P> {}

impl<P: FramePool> PagedBytes<P> {
    /// An empty store.
    pub const fn new(pool: P) -> Self {
        Self::with_base(pool, Bytes::new())
    }

    /// A store that reads as `base` until pages are written over it.
    pub const fn with_base(pool: P, base: Bytes) -> Self {
        Self {
            pool,
            len: base.len() as u64,
            root: None,
            height: 0,
            frames: 0,
            base,
        }
    }

    /// The logical length in bytes.
    pub const fn len(&self) -> u64 {
        self.len
    }

    /// Whether the logical length is zero.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Frames committed, data and index.
    pub const fn frames(&self) -> u64 {
        self.frames
    }

    /// Current tree height (0 for an empty tree or a single data page).
    #[cfg(test)]
    const fn height(&self) -> u8 {
        self.height
    }

    /// Frames a write or commit of `range` would take: the data pages in
    /// it that are absent, the index nodes they need, and the nodes a
    /// taller tree adds.
    pub fn frames_to_commit(&self, range: Range<u64>) -> u64 {
        if range.start >= range.end {
            return 0;
        }
        let first = range.start >> PAGE_SHIFT;
        let last = (range.end - 1) >> PAGE_SHIFT;
        self.grown_cost(height_for(last).max(self.height), first, last)
    }

    /// Frames needed to populate pages `first..=last` of a tree of height
    /// `level`, where a tree taller than this one has new nodes along its
    /// left edge with the old root at the bottom of them.
    fn grown_cost(&self, level: u8, first: u64, last: u64) -> u64 {
        match self.root {
            // The whole tree is new.
            None => absent_cost(level, 0, first, last),
            Some(root) if level == self.height => present_cost(root, level, 0, first, last),
            // A new node above the root. Its child 0 always exists, as the
            // next level of the left edge down to the old root, whether or
            // not the range reaches it; its other children are absent.
            Some(_) => {
                let span = pages_covered(level - 1);
                // A range that runs past this node continues under a
                // sibling, which the level above counts.
                let last_child = (last / span).min(FANOUT as u64 - 1);
                let others = ((first / span).max(1)..=last_child)
                    .map(|index| absent_cost(level - 1, index * span, first, last))
                    .sum::<u64>();
                1 + self.grown_cost(level - 1, first, last) + others
            }
        }
    }

    /// Copies the bytes at `at` into `dst`, up to the end of the store,
    /// and answers how many it copied. Holes and the part of a page past
    /// the backing read as zeros. Never allocates.
    pub fn read(&self, at: u64, dst: &mut [u8]) -> usize {
        if at >= self.len {
            return 0;
        }
        let total = dst
            .len()
            .min(usize::try_from(self.len - at).unwrap_or(usize::MAX));
        let mut done = 0;
        while done < total {
            let position = at + done as u64;
            let offset = (position & (PAGE_SIZE as u64 - 1)) as usize;
            let run = (PAGE_SIZE - offset).min(total - done);
            let out = &mut dst[done..done + run];
            match self.leaf(position >> PAGE_SHIFT) {
                // SAFETY: a committed, initialised data page, and `&self`
                // ensures nothing writes it.
                Some(page) => out.copy_from_slice(&unsafe { page.data() }[offset..offset + run]),
                None => {
                    let backed = self
                        .base
                        .len()
                        .saturating_sub(usize::try_from(position).unwrap_or(usize::MAX))
                        .min(run);
                    if backed > 0 {
                        let from = position as usize;
                        out[..backed].copy_from_slice(&self.base[from..from + backed]);
                    }
                    out[backed..].fill(0);
                }
            }
            done += run;
        }
        total
    }

    /// The data page `page`, if committed.
    fn leaf(&self, page: u64) -> Option<Frame> {
        let mut node = self.root?;
        if page >= pages_covered(self.height) {
            return None;
        }
        for level in (1..=self.height).rev() {
            // SAFETY: an initialised index node, read under `&self`.
            node = unsafe { node.node() }[child_index(page, level)]?;
        }
        Some(node)
    }

    /// Writes `len` bytes at `at`, extending the length to cover them.
    ///
    /// `fill` is called over consecutive runs, none crossing a page, whose
    /// lengths sum to `len`, in order. Newly committed pages are zeroed (or
    /// copied from `base` below its length) before `fill` runs, so `fill`
    /// always receives initialised bytes and never observes stale frame
    /// contents. The gap between the old length and `at` stays a hole.
    ///
    /// `frames` must come from the same pool as `self`, must hold at least
    /// [`Self::frames_to_commit`] of the range as of this call, and `at + len`
    /// must fit a `u64`.
    pub fn write(
        &mut self,
        at: u64,
        len: usize,
        frames: &mut FrameReservation<P>,
        mut fill: impl FnMut(&mut [u8]),
    ) {
        assert!(
            self.pool.same_pool(&frames.pool),
            "FrameReservation must come from the same FramePool as PagedBytes"
        );
        if len == 0 {
            return;
        }
        let end = at
            .checked_add(len as u64)
            .expect("the caller bounds a write to the u64 range");
        debug_assert!(
            frames.available() >= self.frames_to_commit(at..end),
            "the reservation covers PagedBytes::frames_to_commit"
        );
        self.grow_height(height_for((end - 1) >> PAGE_SHIFT), frames);
        let mut done = 0;
        while done < len {
            let position = at + done as u64;
            let offset = (position & (PAGE_SIZE as u64 - 1)) as usize;
            let run = (PAGE_SIZE - offset).min(len - done);
            let page = ensure_leaf(
                &mut self.root,
                self.height,
                &self.base,
                position >> PAGE_SHIFT,
                frames,
                &mut self.frames,
            );
            // SAFETY: a committed, initialised data page exclusively owned
            // through `&mut self`.
            let data = unsafe { page.data_mut() };
            fill(&mut data[offset..offset + run]);
            done += run;
        }
        self.len = self.len.max(end);
    }

    /// Commits every page of `range` that is absent, zeroed or copied from
    /// the backing, so that a later write inside it takes no frame.
    /// `posix_fallocate`'s storage half: the length is the caller's to set.
    ///
    /// `frames` must come from the same pool as `self` and must hold at least
    /// [`Self::frames_to_commit`] of the range.
    pub fn commit(&mut self, range: Range<u64>, frames: &mut FrameReservation<P>) {
        assert!(
            self.pool.same_pool(&frames.pool),
            "FrameReservation must come from the same FramePool as PagedBytes"
        );
        if range.start >= range.end {
            return;
        }
        debug_assert!(
            frames.available() >= self.frames_to_commit(range.clone()),
            "the reservation covers PagedBytes::frames_to_commit"
        );
        let first = range.start >> PAGE_SHIFT;
        let last = (range.end - 1) >> PAGE_SHIFT;
        self.grow_height(height_for(last), frames);
        for page in first..=last {
            ensure_leaf(
                &mut self.root,
                self.height,
                &self.base,
                page,
                frames,
                &mut self.frames,
            );
        }
    }

    /// Raises the root to at least `target`.
    fn grow_height(&mut self, target: u8, frames: &mut FrameReservation<P>) {
        if self.root.is_none() {
            // Nothing to wrap: the root is made at this height on demand.
            self.height = self.height.max(target);
            return;
        }
        while self.height < target {
            let top = frames.pop_zeroed();
            // SAFETY: a freshly zeroed index node nothing else reaches.
            let children = unsafe { top.node_mut() };
            children[0] = self.root;
            self.root = Some(top);
            self.height += 1;
            self.frames += 1;
        }
    }

    /// Sets the length. Growing commits nothing and costs O(1). Shrinking
    /// zeroes the cut page past the new end, so a later extension reads
    /// zeros, clamps the backing, and takes every subtree beyond the cut
    /// out of the tree and returns it for the caller to free outside its
    /// lock.
    pub fn set_len(&mut self, len: u64) -> DetachedPages<P>
    where
        P: Clone,
    {
        let mut detached = DetachedPages::new(self.pool.clone());
        if len >= self.len {
            self.len = len;
            return detached;
        }
        self.len = len;
        if let Ok(len) = usize::try_from(len) {
            self.base.truncate(len);
        }
        if len & (PAGE_SIZE as u64 - 1) != 0
            && let Some(page) = self.leaf(len >> PAGE_SHIFT)
        {
            let from = (len & (PAGE_SIZE as u64 - 1)) as usize;
            // SAFETY: a committed, initialised data page owned through `&mut self`.
            let data = unsafe { page.data_mut() };
            data[from..].fill(0);
        }
        let Some(root) = self.root else {
            return detached;
        };
        let keep = len.div_ceil(PAGE_SIZE as u64);
        if keep == 0 {
            self.root = None;
            detached.push(root, self.height, self.frames);
            self.height = 0;
            self.frames = 0;
            return detached;
        }
        if self.height > 0 {
            let before = detached.frames;
            detach_beyond(root, self.height, 0, keep, &mut detached);
            self.frames -= detached.frames - before;
        }
        self.collapse_root();
        detached
    }

    /// Drops the levels a shrink left unused: an empty root goes, and a
    /// root with only child 0 gives way to it.
    fn collapse_root(&mut self) {
        while self.height > 0
            && let Some(root) = self.root
        {
            let child0 = {
                // SAFETY: an initialised index node owned through `&mut self`.
                let node = unsafe { root.node() };
                if node[1..].iter().any(Option::is_some) {
                    break;
                }
                node[0]
            };
            self.root = child0;
            if self.root.is_none() {
                self.height = 0;
            } else {
                self.height -= 1;
            }
            // SAFETY: `root` has been unlinked from `self` and no reference to
            // it remains live.
            unsafe { free_frame(&self.pool, root) };
            self.frames -= 1;
        }
    }
}

impl<P: FramePool> Drop for PagedBytes<P> {
    fn drop(&mut self) {
        if let Some(root) = self.root.take() {
            free_subtree(&self.pool, root, self.height);
        }
    }
}

/// Frees every frame in the subtree rooted at `root` (at `height`) iteratively.
fn free_subtree<P: FramePool>(pool: &P, root: Frame, height: u8) {
    let mut pending = Vec::new();
    pending.push((root, height));
    while let Some((frame, level)) = pending.pop() {
        if level > 0 {
            // SAFETY: an initialised index node of a subtree being dropped;
            // the shared borrow ends before `free_frame`.
            let node = unsafe { frame.node() };
            pending.extend(node.iter().flatten().map(|child| (*child, level - 1)));
        }
        // SAFETY: `frame` was allocated from `pool` and no reference to it
        // remains live.
        unsafe { free_frame(pool, frame) };
    }
}

/// Frames to populate pages `first..=last` under the existing `node` at
/// `level`, whose first page is `base`.
fn present_cost(node: Frame, level: u8, base: u64, first: u64, last: u64) -> u64 {
    if level == 0 {
        return 0;
    }
    let span = pages_covered(level - 1);
    let low = first.max(base);
    let high = last.min(base + pages_covered(level) - 1);
    if low > high {
        return 0;
    }
    // SAFETY: an initialised index node, read under the caller's `&self`.
    let node = unsafe { node.node() };
    (((low - base) / span)..=((high - base) / span))
        .map(|index| {
            let child_base = base + index * span;
            match node[index as usize] {
                Some(child) => present_cost(child, level - 1, child_base, first, last),
                None => absent_cost(level - 1, child_base, first, last),
            }
        })
        .sum()
}

/// Frames to populate pages `first..=last` under an absent node at
/// `level` whose first page is `base`: the node, and the nodes and pages
/// below it that the range reaches, counted level by level.
fn absent_cost(level: u8, base: u64, first: u64, last: u64) -> u64 {
    let low = first.max(base);
    let high = last.min(base + pages_covered(level) - 1);
    if low > high {
        return 0;
    }
    (0..=level)
        .map(|step| {
            let shift = FANOUT_SHIFT * u32::from(step);
            (high >> shift) - (low >> shift) + 1
        })
        .sum()
}

/// The data page `page`, made from `frames` along with the index nodes
/// above it when absent; `committed` is incremented as each frame is linked
/// into the tree so `self.frames` stays exact even if a caller's closure
/// unwinds later.
///
/// Every newly committed data page is zeroed, with the backing's bytes
/// copied in where the backing reaches.
fn ensure_leaf<P: FramePool>(
    root: &mut Option<Frame>,
    height: u8,
    base: &Bytes,
    page: u64,
    frames: &mut FrameReservation<P>,
    committed: &mut u64,
) -> Frame {
    let mut slot = root;
    let mut level = height;
    loop {
        if level == 0 {
            if slot.is_none() {
                let frame = frames.pop_zeroed();
                let start = usize::try_from(page << PAGE_SHIFT).unwrap_or(usize::MAX);
                if start < base.len() {
                    let backed = (base.len() - start).min(PAGE_SIZE);
                    // SAFETY: a freshly zeroed data page nothing else reaches.
                    let data = unsafe { frame.data_mut() };
                    data[..backed].copy_from_slice(&base[start..start + backed]);
                }
                *slot = Some(frame);
                *committed += 1;
            }
            return slot.expect("the page was just made");
        }
        let node = match *slot {
            Some(node) => node,
            None => {
                let node = frames.pop_zeroed();
                *slot = Some(node);
                *committed += 1;
                node
            }
        };
        // SAFETY: an initialised index node owned through the caller's `&mut`.
        slot = &mut unsafe { node.node_mut() }[child_index(page, level)];
        level -= 1;
    }
}

/// Takes every subtree of `node` that lies wholly at or beyond page
/// `keep` out into `detached`, descending into the one child the cut runs
/// through, and that child too when the cut leaves it empty, so a shrink
/// keeps no index node that holds nothing. `node` is an index node at
/// `level` whose first page is `base`. Answers whether `node` is left with
/// no child.
fn detach_beyond<P: FramePool>(
    node: Frame,
    level: u8,
    base: u64,
    keep: u64,
    detached: &mut DetachedPages<P>,
) -> bool {
    let span = pages_covered(level - 1);
    // SAFETY: an initialised index node owned through the caller's `&mut`.
    let children = unsafe { node.node_mut() };
    let first = (keep.saturating_sub(base) / span) as usize;
    for (index, slot) in children.iter_mut().enumerate().skip(first) {
        let Some(child) = *slot else { continue };
        let child_base = base + index as u64 * span;
        if child_base >= keep {
            *slot = None;
            let frames = subtree_frames(child, level - 1);
            detached.push(child, level - 1, frames);
        } else if level > 1 && detach_beyond(child, level - 1, child_base, keep, detached) {
            *slot = None;
            detached.push(child, level - 1, 1);
        }
    }
    children.iter().all(Option::is_none)
}

/// Frames in the subtree rooted at `node`, counted from the index nodes
/// alone: no data page is touched.
fn subtree_frames(node: Frame, level: u8) -> u64 {
    match level {
        0 => 1,
        1 => {
            // SAFETY: an initialised index node of a subtree being detached.
            1 + unsafe { node.node() }.iter().flatten().count() as u64
        }
        _ => {
            // SAFETY: as above.
            1 + unsafe { node.node() }
                .iter()
                .flatten()
                .map(|child| subtree_frames(*child, level - 1))
                .sum::<u64>()
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use core::alloc::Layout;
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    use super::*;

    /// Garbage byte pattern used by scrubbed-frame tests to verify that
    /// partial writes and holes never expose stale frame contents.
    const GARBAGE: u8 = 0xAA;

    #[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
    #[error("test frame pool exhausted")]
    struct PoolExhausted;

    /// Real heap-backed `FramePool` with exact capacity enforcement,
    /// double-free / foreign-pointer detection, and leak detection on drop.
    struct TestPool {
        limit: usize,
        fill_byte: Option<u8>,
        live: Mutex<BTreeSet<usize>>,
    }

    impl TestPool {
        const LAYOUT: Layout = match Layout::from_size_align(PAGE_SIZE, PAGE_SIZE) {
            Ok(layout) => layout,
            Err(_) => panic!("PAGE_SIZE is a valid layout"),
        };

        /// Pool whose freshly allocated frames are left uninitialised so Miri
        /// catches any read of uninitialised memory.
        fn uninit(limit: usize) -> Self {
            Self {
                limit,
                fill_byte: None,
                live: Mutex::new(BTreeSet::new()),
            }
        }

        /// Pool whose freshly allocated frames are filled with [`GARBAGE`] so
        /// tests verify that stale bytes never leak through holes or partial
        /// writes.
        fn with_garbage(limit: usize) -> Self {
            Self {
                limit,
                fill_byte: Some(GARBAGE),
                live: Mutex::new(BTreeSet::new()),
            }
        }

        fn allocated_frames(&self) -> usize {
            self.live.lock().expect("pool lock").len()
        }
    }

    impl Drop for TestPool {
        fn drop(&mut self) {
            let live = self.live.get_mut().expect("pool lock");
            if !std::thread::panicking() {
                assert!(
                    live.is_empty(),
                    "TestPool dropped with {} leaked frame(s)",
                    live.len()
                );
            }
        }
    }

    // SAFETY: allocates distinct `PAGE_SIZE`-aligned, `PAGE_SIZE`-byte heap
    // allocations via `std::alloc::alloc`, tracks every live address, and
    // frees each exactly once in `deallocate_frame`.
    unsafe impl FramePool for TestPool {
        type Error = PoolExhausted;

        fn allocate_frame(&self) -> Result<NonNull<u8>, Self::Error> {
            let mut live = self.live.lock().expect("pool lock");
            if live.len() >= self.limit {
                return Err(PoolExhausted);
            }
            // SAFETY: `Self::LAYOUT` is non-zero (`PAGE_SIZE == 4096`).
            let ptr = unsafe { std::alloc::alloc(Self::LAYOUT) };
            let ptr = NonNull::new(ptr).expect("host allocation for TestPool failed");
            if let Some(byte) = self.fill_byte {
                // SAFETY: `ptr` was just allocated for `PAGE_SIZE` bytes.
                unsafe { ptr.as_ptr().write_bytes(byte, PAGE_SIZE) };
            }
            assert!(
                live.insert(ptr.addr().get()),
                "allocator returned a duplicate live frame address"
            );
            Ok(ptr)
        }

        unsafe fn deallocate_frame(&self, frame: NonNull<u8>) {
            let mut live = self.live.lock().expect("pool lock");
            assert!(
                live.remove(&frame.addr().get()),
                "double-free or foreign frame passed to TestPool::deallocate_frame"
            );
            // SAFETY: `frame` was allocated with `Self::LAYOUT` and removed
            // from `live` so it is deallocated exactly once.
            unsafe { std::alloc::dealloc(frame.as_ptr(), Self::LAYOUT) };
        }

        fn same_pool(&self, other: &Self) -> bool {
            core::ptr::eq(self, other)
        }
    }

    /// Reserves for `range` and writes `bytes` at `at`.
    fn put(store: &mut PagedBytes<&TestPool>, at: u64, bytes: &[u8]) {
        let range = at..at + bytes.len() as u64;
        let mut frames =
            FrameReservation::take(store.pool, store.frames_to_commit(range)).expect("frames");
        let mut rest = bytes;
        store.write(at, bytes.len(), &mut frames, |run| {
            let (head, tail) = rest.split_at(run.len());
            run.copy_from_slice(head);
            rest = tail;
        });
        assert!(rest.is_empty(), "fill covered every byte");
        assert_eq!(frames.available(), 0, "exact reservation consumed");
    }

    fn get(store: &PagedBytes<&TestPool>, at: u64, len: usize) -> Vec<u8> {
        let mut out = vec![GARBAGE; len];
        let read = store.read(at, &mut out);
        out.truncate(read);
        out
    }

    /// A length is a number, not storage.
    #[test]
    fn growing_the_length_commits_nothing() {
        let pool = TestPool::uninit(16);
        let mut store = PagedBytes::new(&pool);
        assert!(store.is_empty());
        assert!(store.set_len(1 << 40).is_empty());
        assert_eq!(store.len(), 1 << 40);
        assert!(!store.is_empty());
        assert_eq!(store.frames(), 0);
        assert_eq!(pool.allocated_frames(), 0);
        assert_eq!(get(&store, (1 << 40) - 8, 64), vec![0; 8]);
    }

    /// One byte at the end of a 1 TiB hole is a data page and four index
    /// levels, and the height does not move until that write.
    #[test]
    fn one_byte_at_a_terabyte_commits_five_frames() {
        let pool = TestPool::uninit(16);
        let mut store = PagedBytes::new(&pool);
        store.set_len(1 << 40);
        assert_eq!(store.height(), 0, "a length does not grow the tree");
        assert_eq!(store.frames_to_commit((1 << 40) - 1..1 << 40), 5);

        put(&mut store, (1 << 40) - 1, &[0x7e]);
        assert_eq!(store.frames(), 5);
        assert_eq!(store.height(), 4);
        assert_eq!(pool.allocated_frames(), 5);
        assert_eq!(get(&store, (1 << 40) - 2, 2), [0, 0x7e]);
        assert_eq!(store.len(), 1 << 40);
    }

    /// Boundary offsets near `u64::MAX` reach the maximum radix-tree height
    /// (height 6) without overflow and clean up cleanly on drop.
    #[test]
    fn boundary_offsets_near_u64_max() {
        let pool = TestPool::uninit(32);
        let mut store = PagedBytes::new(&pool);
        let near_max = u64::MAX - 1;
        let needed = store.frames_to_commit(near_max..u64::MAX);
        assert_eq!(needed, 7, "6 index levels plus 1 data page");
        put(&mut store, near_max, &[0xAB]);
        assert_eq!(store.height(), 6);
        assert_eq!(store.frames(), 7);
        assert_eq!(store.len(), u64::MAX);
        assert_eq!(get(&store, near_max - 1, 4), [0, 0xAB]);

        // Shrinking to page 0 detaches the entire height-6 spine.
        let detached = store.set_len(0);
        assert_eq!(detached.frames(), 7);
        assert_eq!(store.frames(), 0);
        assert_eq!(store.height(), 0);
        drop(detached);
        assert_eq!(pool.allocated_frames(), 0);
    }

    /// The count a write is told it needs is the count it takes, across
    /// an empty store, a store the write makes taller, and a store it
    /// fills in.
    #[test]
    fn frames_to_commit_is_what_a_write_takes() {
        let pool = TestPool::uninit(128);
        let mut store = PagedBytes::new(&pool);
        let ranges: [Range<u64>; 7] = [
            0..1,
            100..PAGE_SIZE as u64 * 3,
            PAGE_SIZE as u64 * 600..PAGE_SIZE as u64 * 601,
            PAGE_SIZE as u64 * 5..PAGE_SIZE as u64 * 12,
            (1 << 30)..(1 << 30) + 9000,
            PAGE_SIZE as u64 * 2..PAGE_SIZE as u64 * 4,
            (1 << 45)..(1 << 45) + 1,
        ];
        for range in ranges {
            let before = store.frames();
            let promised = store.frames_to_commit(range.clone());
            let bytes = vec![0x11; (range.end - range.start) as usize];
            put(&mut store, range.start, &bytes);
            assert_eq!(store.frames() - before, promised, "{range:?}");
            assert_eq!(store.frames_to_commit(range.clone()), 0, "{range:?}");
            assert_eq!(get(&store, range.start, bytes.len()), bytes);
        }
    }

    /// A write that makes the tree taller and crosses from one subtree of the
    /// new root into the next is promised what it takes: the pages under the
    /// sibling are counted once, by the level that owns them.
    #[test]
    fn a_range_crossing_subtrees_of_a_taller_tree_is_counted_once() {
        let pool = TestPool::uninit(64);
        let mut store = PagedBytes::new(&pool);
        put(&mut store, 0, &[1]);
        assert_eq!(store.height(), 0);

        // The last page under child 0 at height 2 and the 3 pages after it
        // under child 1.
        let boundary = pages_covered(1);
        let range = PAGE_SIZE as u64 * (boundary - 1)..PAGE_SIZE as u64 * (boundary + 3);
        // 4 data pages; above them 2 level-1 nodes (child 0 already wraps old
        // root as its child 0, child 1 is new), and 1 level-2 root.
        let promised = store.frames_to_commit(range.clone());
        assert_eq!(promised, 4 + 2 + 1);
        let before = store.frames();
        let bytes = vec![0x44; (range.end - range.start) as usize];
        put(&mut store, range.start, &bytes);
        assert_eq!(store.height(), 2);
        assert_eq!(store.frames() - before, promised);
        assert_eq!(get(&store, 0, 1), [1]);
        assert_eq!(get(&store, range.start, bytes.len()), bytes);
    }

    /// A shrink that cuts a page out from under index nodes holding
    /// nothing else takes those nodes too: no frame stays committed for an
    /// empty subtree.
    #[test]
    fn a_shrink_keeps_no_empty_index_node() {
        let pool = TestPool::uninit(32);
        let mut store = PagedBytes::new(&pool);
        put(&mut store, 0, &[1]);
        // One page far out: three index levels above it, sharing only the
        // root with page 0's path.
        let far = PAGE_SIZE as u64 * (pages_covered(2) + 1);
        put(&mut store, far, &[2]);
        assert_eq!(store.height(), 3);
        assert_eq!(store.frames(), 1 + 2 + 1 + 1 + 2);

        // The cut runs through the far page's level-1 node, one page
        // before it, where nothing is committed.
        let detached = store.set_len(far);
        assert_eq!(detached.frames(), 3, "the page and both nodes above it");
        drop(detached);
        assert_eq!(store.height(), 0, "only page 0 is left");
        assert_eq!(store.frames(), 1);
        assert_eq!(pool.allocated_frames(), 1);
        assert_eq!(get(&store, 0, 1), [1]);
    }

    /// Holes read zeros, and a partial write to a fresh page leaves the rest
    /// of that page zero, whatever the frame held before.
    #[test]
    fn holes_and_partial_pages_read_zeros() {
        let pool = TestPool::with_garbage(32);
        let mut store = PagedBytes::new(&pool);
        put(&mut store, PAGE_SIZE as u64 * 5 + 100, &[1, 2, 3, 4]);
        assert_eq!(store.len(), PAGE_SIZE as u64 * 5 + 104);

        let page = get(&store, PAGE_SIZE as u64 * 5, PAGE_SIZE);
        assert_eq!(page.len(), 104);
        assert!(page[..100].iter().all(|byte| *byte == 0));
        assert_eq!(page[100..], [1, 2, 3, 4]);
        store.set_len(PAGE_SIZE as u64 * 6);
        let page = get(&store, PAGE_SIZE as u64 * 5, PAGE_SIZE);
        assert_eq!(page.len(), PAGE_SIZE);
        assert!(page[104..].iter().all(|byte| *byte == 0));
        assert!(get(&store, 0, PAGE_SIZE * 5).iter().all(|byte| *byte == 0));
        assert_eq!(store.read(store.len(), &mut [0; 4]), 0);
    }

    /// A write that covers whole pages hands `fill` page-sized runs, in
    /// order, and a ragged one splits at the page edges. Even on a whole-page
    /// write against an uninitialised pool, `fill` observes initialised zeros
    /// (verified under Miri).
    #[test]
    fn fill_runs_follow_the_page_edges_and_receive_initialised_slices() {
        let pool = TestPool::uninit(32);
        let mut store = PagedBytes::new(&pool);
        let at = PAGE_SIZE as u64 - 10;
        let len = PAGE_SIZE * 2 + 30;
        let mut frames =
            FrameReservation::take(&pool, store.frames_to_commit(at..at + len as u64)).unwrap();
        let mut runs = Vec::new();
        store.write(at, len, &mut frames, |run| {
            // Reading every byte before overwriting proves Miri sees
            // initialised memory even for whole-page runs.
            assert!(run.iter().all(|&b| b == 0));
            runs.push(run.len());
            run.fill(0x5c);
        });
        assert_eq!(runs, [10, PAGE_SIZE, PAGE_SIZE, 20]);
        assert_eq!(frames.available(), 0);
        assert!(get(&store, at, len).iter().all(|byte| *byte == 0x5c));
        assert!(get(&store, 0, at as usize).iter().all(|byte| *byte == 0));
    }

    /// After a shrink to the middle of a page, growing again reads zeros
    /// past the cut, not what the page held.
    #[test]
    fn shrinking_mid_page_then_growing_reads_zeros_past_the_cut() {
        let pool = TestPool::with_garbage(32);
        let mut store = PagedBytes::new(&pool);
        put(&mut store, 0, &vec![0x11; PAGE_SIZE * 3]);
        assert_eq!(store.frames(), 4);

        let cut = PAGE_SIZE as u64 + 100;
        let detached = store.set_len(cut);
        assert_eq!(detached.frames(), 1, "the third page");
        drop(detached);
        assert_eq!(store.frames(), 3);
        store.set_len(PAGE_SIZE as u64 * 3);

        let read = get(&store, 0, PAGE_SIZE * 3);
        assert_eq!(read.len(), PAGE_SIZE * 3);
        assert!(read[..cut as usize].iter().all(|byte| *byte == 0x11));
        assert!(read[cut as usize..].iter().all(|byte| *byte == 0));
    }

    /// Everything the store committed goes back, through drop, a detached
    /// subtree and the batched path alike, and a shrink that leaves one child
    /// collapses the levels above it.
    #[test]
    fn dropping_and_detaching_return_the_pool_to_its_baseline() {
        let pool = TestPool::uninit(128);
        let mut store = PagedBytes::new(&pool);
        put(&mut store, 0, &vec![0x22; PAGE_SIZE * 20]);
        put(&mut store, PAGE_SIZE as u64 * 600, &[1]);
        put(&mut store, PAGE_SIZE as u64 * 1200, &[2]);
        assert_eq!(store.height(), 2);
        let committed = store.frames();
        assert_eq!(pool.allocated_frames(), committed as usize);

        let mut detached = store.set_len(PAGE_SIZE as u64 * 10);
        assert_eq!(store.height(), 1, "the root keeps only child 0");
        assert_eq!(store.frames(), 11, "a node and ten pages");
        assert_eq!(detached.frames() + store.frames() + 1, committed);
        let mut batches = 0;
        let mut freed = 0;
        while !detached.is_empty() {
            let step = detached.free_batch(4);
            assert!(step > 0, "a detached subtree with frames left frees some");
            freed += step as u64;
            batches += 1;
        }
        assert!(batches > 1, "a multi-frame subtree frees in steps");
        assert_eq!(freed + store.frames() + 1, committed);
        assert_eq!(pool.allocated_frames(), store.frames() as usize);

        let detached = store.set_len(0);
        assert_eq!(detached.frames(), 11);
        assert_eq!(store.frames(), 0);
        drop(detached);
        assert_eq!(pool.allocated_frames(), 0);

        put(&mut store, 0, &vec![0x33; PAGE_SIZE * 10]);
        drop(store);
        assert_eq!(pool.allocated_frames(), 0);
    }

    /// A pool that cannot serve the reservation refuses it whole and keeps
    /// nothing; what a write does not take goes back on drop.
    #[test]
    fn a_short_pool_refuses_the_reservation_and_surplus_returns() {
        let pool = TestPool::uninit(6);
        let mut store = PagedBytes::new(&pool);
        let needed = store.frames_to_commit(0..PAGE_SIZE as u64 * 8);
        assert_eq!(needed, 9);
        let refused = FrameReservation::take(&pool, needed)
            .err()
            .expect("refused");
        assert_eq!(refused.needed, 9);
        assert_eq!(refused.source, PoolExhausted);
        assert_eq!(
            pool.allocated_frames(),
            0,
            "the partial reservation went back"
        );
        assert_eq!(store.frames(), 0);
        assert_eq!(store.len(), 0);
        assert_eq!(get(&store, 0, 8), Vec::<u8>::new());

        // The six that remain serve a write of one page and its nodes, and
        // the surplus goes back when the reservation drops.
        let mut frames = FrameReservation::take(&pool, 6).expect("fits");
        assert_eq!(frames.available(), 6);
        assert_eq!(pool.allocated_frames(), 6);
        let at = PAGE_SIZE as u64 * 600;
        assert_eq!(store.frames_to_commit(at..at + 1), 3);
        store.write(at, 1, &mut frames, |run| run.fill(9));
        assert_eq!(frames.available(), 3);
        drop(frames);
        assert_eq!(pool.allocated_frames(), 3);
        drop(store);
        assert_eq!(pool.allocated_frames(), 0);
    }

    /// A store over a backing reads it, commits only the pages it is
    /// written to, and keeps the backing's bytes in them.
    #[test]
    fn a_backed_store_copies_only_the_pages_it_writes() {
        let pool = TestPool::with_garbage(32);
        let content: Vec<u8> = (0..PAGE_SIZE * 3 + 100)
            .map(|index| (index % 251) as u8)
            .collect();
        let mut store = PagedBytes::with_base(&pool, Bytes::from(content.clone()));
        assert_eq!(store.len(), content.len() as u64);
        assert_eq!(store.frames(), 0);
        assert_eq!(pool.allocated_frames(), 0);
        assert_eq!(get(&store, 0, content.len() + 50), content);

        put(&mut store, PAGE_SIZE as u64 + 7, &[0xff]);
        // A data page and the node above it.
        assert_eq!(store.frames(), 2);
        assert_eq!(pool.allocated_frames(), 2);
        let mut expected = content.clone();
        expected[PAGE_SIZE + 7] = 0xff;
        assert_eq!(get(&store, 0, content.len()), expected);

        // A write past the backing's end takes the partial last page from
        // it too, and zeros after it.
        put(&mut store, PAGE_SIZE as u64 * 3 + 100, &[0xee]);
        let tail = get(&store, PAGE_SIZE as u64 * 3, 102);
        assert_eq!(tail[..100], content[PAGE_SIZE * 3..]);
        assert_eq!(tail[100..], [0xee]);

        // Shrinking clamps the backing, so growing reads zeros.
        store.set_len(PAGE_SIZE as u64 + 10);
        store.set_len(PAGE_SIZE as u64 * 4);
        let shrunk = get(&store, 0, PAGE_SIZE * 4);
        assert_eq!(shrunk[..PAGE_SIZE + 7], expected[..PAGE_SIZE + 7]);
        assert_eq!(shrunk[PAGE_SIZE + 7], 0xff);
        assert_eq!(
            shrunk[PAGE_SIZE + 8..PAGE_SIZE + 10],
            expected[PAGE_SIZE + 8..PAGE_SIZE + 10]
        );
        assert!(shrunk[PAGE_SIZE + 10..].iter().all(|byte| *byte == 0));
    }

    /// Committing a range takes its pages once and leaves the length and
    /// the bytes alone.
    #[test]
    fn commit_populates_pages_without_changing_the_length() {
        let pool = TestPool::with_garbage(32);
        let mut store = PagedBytes::new(&pool);
        let range = 0..PAGE_SIZE as u64 * 4 + 1;
        let needed = store.frames_to_commit(range.clone());
        assert_eq!(needed, 6, "five pages and one index node");
        let mut frames = FrameReservation::take(&pool, needed).unwrap();
        store.commit(range.clone(), &mut frames);
        assert_eq!(frames.available(), 0);
        assert_eq!(store.frames(), needed);
        assert_eq!(store.len(), 0);
        assert_eq!(store.frames_to_commit(range), 0);
        store.set_len(PAGE_SIZE as u64 * 5);
        assert!(get(&store, 0, PAGE_SIZE * 5).iter().all(|byte| *byte == 0));
        drop(store);
        assert_eq!(pool.allocated_frames(), 0);
    }

    /// Passing a reservation from a different pool must fail fast rather than
    /// mixing frames across pools.
    #[test]
    #[should_panic(expected = "same FramePool")]
    fn rejects_reservation_from_different_pool() {
        let pool_a = TestPool::uninit(8);
        let pool_b = TestPool::uninit(8);
        let mut store = PagedBytes::new(&pool_a);
        let mut frames = FrameReservation::take(&pool_b, 1).unwrap();
        store.write(0, 1, &mut frames, |run| run.fill(1));
    }

    /// `PagedBytes` is `Sync` for concurrent readers and `Send` across threads.
    #[test]
    fn concurrent_reads_across_threads() {
        let pool = TestPool::uninit(32);
        let mut store = PagedBytes::new(&pool);
        put(&mut store, 0, &[0x12; 16]);
        put(&mut store, PAGE_SIZE as u64 * 600 + 3, &[0x34; 8]);

        std::thread::scope(|scope| {
            let store_ref = &store;
            for _ in 0..2 {
                scope.spawn(move || {
                    let mut buf = [0u8; 16];
                    assert_eq!(store_ref.read(0, &mut buf), 16);
                    assert_eq!(buf, [0x12; 16]);
                    let mut far = [0u8; 8];
                    assert_eq!(store_ref.read(PAGE_SIZE as u64 * 600 + 3, &mut far), 8);
                    assert_eq!(far, [0x34; 8]);
                });
            }
        });
    }
}
