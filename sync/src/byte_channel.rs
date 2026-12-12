//! Async byte-stream channels used to connect a spawned child component's
//! stdio streams, pipes, and socketpairs.
//!
//! Writers can be cloned freely, and EOF is delivered once *every* writer
//! has been dropped. Readers can be cloned too — a guest's threads share a
//! pipe's descriptor, and epoll waits on it beside them — and the reader
//! side closes once every reader has been dropped. Data and EOF wake every
//! parked reader, and room or a closed reader wakes every parked writer.
//!
//! Every operation is async — nothing here ever spins or blocks the
//! cooperative executor.
//!
//! # Storage and zero-allocation steady state
//!
//! Buffered bytes live in a contiguous power-of-two ring buffer bounded at
//! [`BYTE_CHANNEL_CAPACITY_BYTES`]. Small channels (control traffic, short
//! stdout lines, ping-pong pipes) stay inside an inline
//! [`BYTE_CHANNEL_INLINE_BYTES`] buffer with zero heap allocations beyond the
//! channel allocation itself. Larger transfers grow lazily on the heap up to
//! [`BYTE_CHANNEL_CAPACITY_BYTES`] and reuse that slab for the lifetime of the
//! channel. Direct slice operations ([`ByteWriter::try_write_slice`],
//! [`ByteWriter::poll_write_slice`], [`ByteWriter::try_write_with`],
//! [`ByteReader::try_read_into`], [`ByteReader::poll_read_into`]) copy
//! directly between caller buffers and the ring with zero steady-state heap
//! allocations.
//!
//! # Flow control
//!
//! The ring holds at most [`BYTE_CHANNEL_CAPACITY_BYTES`] bytes. That bound is
//! *flow control*, not an assertion: a guest that writes faster than its
//! reader drains must be made to wait, never to kill the kernel.
//! [`ByteWriter::try_write`] reports [`TryWrite::Full`] and hands the chunk
//! back to the caller; [`ByteWriter::try_write_slice`] reports
//! [`TryWriteSlice::Full`] when the ring is completely full;
//! [`ByteWriter::write`] and [`ByteWriter::poll_write_slice`] park the calling
//! task on the `writable` signal until room appears. No byte is ever dropped
//! on a full channel and a transiently full channel is never reported as an
//! error.
//!
//! A parked writer is resumed as soon as any read frees room — the resume
//! threshold is "the ring is no longer full", identical to the predicate the
//! writer parked on. A lower watermark would deadlock peers that alternate: a
//! reader that consumes part of a burst and then waits for the writer's next
//! chunk would never let the writer past a half-full buffer.
//!
//! # Concurrency contract (SMP)
//!
//! - `ByteQueue` holds the ring buffer behind a `spin::Mutex` together with an
//!   atomic `buffered` byte count updated under the lock (`Release`) and
//!   observed lock-free (`Acquire`) on readiness and empty-read fast paths.
//!   The lock is held only for the duration of a ring copy or clear and never
//!   across a wake or an `.await`.
//! - `queue`, `readable`, and `writable` sit on separate cache lines
//!   (`CachePadded`) so a producer on one CPU and a consumer on another do not
//!   false-share wake signals against ring transfers.
//! - The packed close flags (`closed`: `CLOSED_READER | CLOSED_WRITER`) live
//!   inside `ByteQueue` beside `buffered` and `ring` so hot-path checks stay
//!   on the queue's cache line. Close is published with `Release` and observed
//!   with `Acquire`, so a writer that sees "open" and then pushes under the
//!   queue lock cannot race a `close_reader` that already drained the ring:
//!   `close_reader` sets `CLOSED_READER` *while holding* the queue lock.
//! - Each direction has its own [`ByteSignal`]. A signal is a broadcast: a
//!   generation counter plus a waker set guarded by its own `spin::Mutex`. It
//!   stores no permit, so no wake outlives the queue state it was raised for
//!   and no waiter can take a wake another waiter needed. `notify_all` drains
//!   the entire waker set under a single lock acquisition and increments
//!   `drain_epoch` (`Release`), letting woken waiters skip locking `wakers`
//!   during cleanup.
//! - Wakeup safety (no lost wakeups) rests on single-word modification order
//!   over [`ByteSignal::state`], which packs a 63-bit broadcast generation
//!   (bits `63..1`) together with a `HAS_WAITERS` flag (bit 0). A notifier
//!   advances the generation with a single `fetch_add(2, AcqRel)` and returns
//!   immediately when bit 0 was clear — no `SeqCst` fence or secondary load.
//!   A parking waiter pushes its waker under `wakers` and executes
//!   `fetch_or(1, AcqRel)` on the same `state` word; because both RMWs are
//!   totally ordered in `state`'s modification order, either the notifier
//!   observes `HAS_WAITERS` set and acquires `wakers` to wake the waiter, or
//!   the waiter observes the advanced generation, removes its waker, and
//!   returns `Ready`.

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::mem::MaybeUninit;
use core::task::{Context, Poll, Waker};

use bytes::Bytes;
use crossbeam_utils::CachePadded;
use heapless::Vec as HeapVec;

use crate::sync_prim::{
    AtomicU8, AtomicU64, AtomicUsize, ChannelArc as Arc, Ordering, SpinMutex as Mutex,
};

/// Maximum bytes buffered in one channel before backpressure parks writers.
///
/// 256 KiB (power of two, four 64 KiB stream chunks) allows concurrent SMP
/// producer/consumer pipelining without lockstep backpressure while staying
/// inside a single core's L2 cache and bounding worst-case per-pipe kernel
/// memory.
pub const BYTE_CHANNEL_CAPACITY_BYTES: usize = 256 * 1024;
/// Inline ring buffer capacity inside `ByteChannel`. Covers small control
/// pipes, shell status lines, and ping-pong payloads with zero heap
/// allocations beyond the channel itself.
const BYTE_CHANNEL_INLINE_BYTES: usize = 512;
/// Minimum heap allocation when a channel spills past the inline ring.
const BYTE_CHANNEL_HEAP_INITIAL_BYTES: usize = 4096;
/// Maximum bytes materialized in a single `Bytes`-returning read (`read`,
/// `try_read`, `poll_read`), matching the kernel's 64 KiB guest I/O chunk
/// bound.
const BYTE_CHANNEL_READ_CHUNK_BYTES: usize = 64 * 1024;
/// Waiters parked without touching the allocator. One reader and one writer
/// task per channel is the norm; guest threads sharing a pipe can exceed it,
/// and those spill into [`WakerSet::overflow`] rather than panicking a kernel
/// that a guest can drive.
const BYTE_CHANNEL_WAKER_CAPACITY: usize = 4;

const CLOSED_READER: u8 = 1 << 0;
const CLOSED_WRITER: u8 = 1 << 1;

/// Copies initialized bytes from `src` into uninitialized storage `dst`.
#[inline]
fn write_uninit_slice(dst: &mut [MaybeUninit<u8>], src: &[u8]) {
    assert_eq!(dst.len(), src.len());
    // SAFETY: `src` and `dst` are non-overlapping valid slices of equal length,
    // and `MaybeUninit<u8>` has the same layout as `u8`.
    unsafe {
        core::ptr::copy_nonoverlapping(src.as_ptr(), dst.as_mut_ptr().cast::<u8>(), src.len());
    }
}

/// Reinterprets a slice of initialized `MaybeUninit<u8>` as `&[u8]`.
///
/// # Safety
///
/// Every element of `slice` must have been initialized.
#[inline]
unsafe fn assume_init_slice(slice: &[MaybeUninit<u8>]) -> &[u8] {
    // SAFETY: caller guarantees every element is initialized; `MaybeUninit<u8>`
    // is `#[repr(transparent)]` over `u8`.
    unsafe { core::slice::from_raw_parts(slice.as_ptr().cast::<u8>(), slice.len()) }
}

/// Reinterprets a mutable slice of initialized `MaybeUninit<u8>` as `&mut [u8]`.
///
/// # Safety
///
/// Every element of `slice` must have been initialized.
#[inline]
unsafe fn assume_init_slice_mut(slice: &mut [MaybeUninit<u8>]) -> &mut [u8] {
    // SAFETY: caller guarantees every element is initialized; `MaybeUninit<u8>`
    // is `#[repr(transparent)]` over `u8`.
    unsafe { core::slice::from_raw_parts_mut(slice.as_mut_ptr().cast::<u8>(), slice.len()) }
}

/// A single byte-stream channel, closable from both ends.
struct ByteChannel {
    /// Contiguous ring buffer, lock-free occupancy counter, and packed close
    /// flags, padded away from the wake signals so producer/consumer transfers
    /// do not false-share signal atomics across processors.
    queue: CachePadded<ByteQueue>,
    /// Wakes every parked consumer when new bytes or a close event are
    /// available.
    readable: CachePadded<ByteSignal>,
    /// Notifies producers parked on a full ring that room appeared or that the
    /// channel closed under them.
    writable: CachePadded<ByteSignal>,
    writer_handles: AtomicUsize,
    reader_handles: AtomicUsize,
}

impl ByteChannel {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            queue: CachePadded::new(ByteQueue::new()),
            readable: CachePadded::new(ByteSignal::new()),
            writable: CachePadded::new(ByteSignal::new()),
            writer_handles: AtomicUsize::new(1),
            reader_handles: AtomicUsize::new(1),
        })
    }

    fn push_all_bytes(&self, bytes: Bytes) -> Result<QueuePush, ClosedPeer> {
        self.queue.push_all_if_open(bytes)
    }

    fn push_slice(&self, src: &[u8]) -> TryWriteSlice {
        let result = self.queue.push_slice_if_open(src);
        if matches!(result, TryWriteSlice::Written(n) if n > 0) {
            self.readable.notify_all();
        }
        result
    }

    fn push_with(&self, max_len: usize, fill: impl FnMut(&mut [u8])) -> TryWriteSlice {
        let result = self.queue.push_with_if_open(max_len, fill);
        if matches!(result, TryWriteSlice::Written(n) if n > 0) {
            self.readable.notify_all();
        }
        result
    }

    /// Pop up to [`BYTE_CHANNEL_READ_CHUNK_BYTES`] bytes and advance the
    /// writable signal so any parked writer re-checks free capacity.
    fn pop(&self) -> Option<Bytes> {
        let bytes = self.queue.pop_limit(BYTE_CHANNEL_READ_CHUNK_BYTES);
        if bytes.is_some() {
            self.writable.notify_all();
        }
        bytes
    }

    fn close_reader(&self) {
        self.queue.close_reader();
        self.readable.notify_all();
        self.writable.notify_all();
    }

    /// Publish that every writer is gone: EOF for every reader.
    fn close_writer(&self) {
        self.queue.close_writer();
        self.readable.notify_all();
        self.writable.notify_all();
    }

    #[inline]
    fn is_closed(&self) -> bool {
        self.queue.is_closed()
    }
}

struct ByteQueue {
    /// Mirrors `ring.len`; stored with `Release` under `ring` lock so
    /// readiness checks and empty-read fast paths need not acquire the spin
    /// lock.
    buffered: AtomicUsize,
    /// Bitmask of `CLOSED_READER` / `CLOSED_WRITER`, co-located on `ByteQueue`'s
    /// cache line so transfer fast paths check closure with a single load.
    closed: AtomicU8,
    ring: Mutex<ByteRing>,
}

struct ByteRing {
    inline: [MaybeUninit<u8>; BYTE_CHANNEL_INLINE_BYTES],
    heap: Option<Box<[MaybeUninit<u8>]>>,
    /// Read cursor (`0 <= head < cap`). Reset to `0` whenever `len == 0` so
    /// ping-pong and bursty traffic stay contiguous on the first cache lines.
    head: usize,
    /// Unread byte count (`0 <= len <= BYTE_CHANNEL_CAPACITY_BYTES`).
    len: usize,
    /// Prefix length (`0 <= init_end <= cap`) of the active buffer whose bytes
    /// are guaranteed initialized. Allows `write_with` to avoid zero-filling
    /// already-initialized ring segments.
    init_end: usize,
    /// Monotonic count of all bytes ever written into this ring.
    total_written: u64,
    /// Monotonic count of all bytes ever popped or discarded from this ring.
    total_read: u64,
}

/// Outcome of an all-or-nothing `Bytes` push against the bounded ring.
enum QueuePush {
    Pushed,
    /// The ring does not have enough room for the entire chunk; the chunk is
    /// handed back untouched.
    Full(Bytes),
}

impl ByteQueue {
    #[cfg(not(loom))]
    const fn new() -> Self {
        Self {
            buffered: AtomicUsize::new(0),
            closed: AtomicU8::new(0),
            ring: Mutex::new(ByteRing::new()),
        }
    }

    #[cfg(loom)]
    fn new() -> Self {
        Self {
            buffered: AtomicUsize::new(0),
            closed: AtomicU8::new(0),
            ring: Mutex::new(ByteRing::new()),
        }
    }

    #[inline]
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) != 0
    }

    #[inline]
    fn is_reader_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) & CLOSED_READER != 0
    }

    #[inline]
    fn is_writer_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) & CLOSED_WRITER != 0
    }

    fn buffered_len(&self) -> usize {
        self.buffered.load(Ordering::Acquire)
    }

    fn push_all_if_open(&self, bytes: Bytes) -> Result<QueuePush, ClosedPeer> {
        let mut ring = self.ring.lock();
        if self.is_closed() {
            return Err(ClosedPeer);
        }
        if ring.available_space() < bytes.len() {
            return Ok(QueuePush::Full(bytes));
        }
        let written = ring.write_slice(&bytes);
        debug_assert_eq!(written, bytes.len());
        self.buffered.store(ring.len, Ordering::Release);
        Ok(QueuePush::Pushed)
    }

    fn push_slice_if_open_with_offset(&self, src: &[u8]) -> (TryWriteSlice, u64) {
        let mut ring = self.ring.lock();
        let start_offset = ring.total_written;
        if self.is_closed() {
            return (TryWriteSlice::Closed, start_offset);
        }
        if src.is_empty() {
            return (TryWriteSlice::Written(0), start_offset);
        }
        if ring.is_full() {
            return (TryWriteSlice::Full, start_offset);
        }
        let written = ring.write_slice(src);
        self.buffered.store(ring.len, Ordering::Release);
        (TryWriteSlice::Written(written), start_offset)
    }

    fn push_slice_if_open(&self, src: &[u8]) -> TryWriteSlice {
        self.push_slice_if_open_with_offset(src).0
    }

    fn push_with_if_open(&self, max_len: usize, fill: impl FnMut(&mut [u8])) -> TryWriteSlice {
        let mut ring = self.ring.lock();
        if self.is_closed() {
            return TryWriteSlice::Closed;
        }
        if max_len == 0 {
            return TryWriteSlice::Written(0);
        }
        if ring.is_full() {
            return TryWriteSlice::Full;
        }
        let written = ring.write_with(max_len, fill);
        self.buffered.store(ring.len, Ordering::Release);
        TryWriteSlice::Written(written)
    }

    /// Reads up to `dst.len()` bytes directly into `dst`, returning the count
    /// copied.
    fn read_into(&self, dst: &mut [u8]) -> usize {
        let mut ring = self.ring.lock();
        let read = ring.read_into(dst);
        if read > 0 {
            self.buffered.store(ring.len, Ordering::Release);
        }
        read
    }

    fn pop_limit_with_offset(&self, limit: usize) -> Option<(Bytes, u64)> {
        if self.buffered.load(Ordering::Acquire) == 0 || limit == 0 {
            return None;
        }
        let mut ring = self.ring.lock();
        let start_offset = ring.total_read;
        let bytes = ring.pop_bytes(limit);
        if bytes.is_some() {
            self.buffered.store(ring.len, Ordering::Release);
        }
        bytes.map(|b| (b, start_offset))
    }

    fn pop_limit(&self, limit: usize) -> Option<Bytes> {
        self.pop_limit_with_offset(limit).map(|(b, _)| b)
    }

    /// Copies up to `limit` buffered bytes without consuming them (for `tee(2)`).
    fn peek_limit(&self, limit: usize) -> Option<Bytes> {
        if self.buffered.load(Ordering::Acquire) == 0 || limit == 0 {
            return None;
        }
        self.ring.lock().peek_bytes(limit)
    }

    fn is_empty(&self) -> bool {
        self.buffered.load(Ordering::Acquire) == 0
    }

    fn is_full(&self) -> bool {
        self.buffered.load(Ordering::Acquire) >= BYTE_CHANNEL_CAPACITY_BYTES
    }

    fn close_reader(&self) {
        let mut ring = self.ring.lock();
        self.closed.fetch_or(CLOSED_READER, Ordering::Release);
        ring.clear();
        self.buffered.store(0, Ordering::Release);
    }

    fn close_writer(&self) {
        self.closed.fetch_or(CLOSED_WRITER, Ordering::Release);
    }

    #[cfg(test)]
    const fn capacity(&self) -> usize {
        BYTE_CHANNEL_CAPACITY_BYTES
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.buffered.load(Ordering::Acquire)
    }
}

impl ByteRing {
    const fn new() -> Self {
        Self {
            inline: [const { MaybeUninit::uninit() }; BYTE_CHANNEL_INLINE_BYTES],
            heap: None,
            head: 0,
            len: 0,
            init_end: 0,
            total_written: 0,
            total_read: 0,
        }
    }

    #[inline]
    fn buf(&self) -> &[MaybeUninit<u8>] {
        match self.heap.as_deref() {
            Some(heap) => heap,
            None => &self.inline,
        }
    }

    #[inline]
    fn buf_mut_and_init(&mut self) -> (&mut [MaybeUninit<u8>], &mut usize) {
        let buf = match self.heap.as_deref_mut() {
            Some(heap) => heap,
            None => &mut self.inline,
        };
        (buf, &mut self.init_end)
    }

    #[inline]
    fn cap(&self) -> usize {
        self.buf().len()
    }

    #[inline]
    fn available_space(&self) -> usize {
        BYTE_CHANNEL_CAPACITY_BYTES.saturating_sub(self.len)
    }

    #[inline]
    fn is_full(&self) -> bool {
        self.len >= BYTE_CHANNEL_CAPACITY_BYTES
    }

    /// Ensures `buf[start..end]` is initialized and returns it as `&mut [u8]`,
    /// advancing `init_end` whenever the segment extends the initialized prefix.
    #[inline]
    fn ensure_init_segment<'a>(
        buf: &'a mut [MaybeUninit<u8>],
        init_end: &mut usize,
        start: usize,
        end: usize,
    ) -> &'a mut [u8] {
        if end > *init_end {
            let zero_start = start.max(*init_end);
            buf[zero_start..end].fill(MaybeUninit::new(0));
            if start <= *init_end {
                *init_end = end;
            }
        }
        // SAFETY: `buf[start..zero_start]` lies within `0..*init_end` (already
        // initialized) and `buf[zero_start..end]` was just filled with zero.
        unsafe { assume_init_slice_mut(&mut buf[start..end]) }
    }

    fn grow_for(&mut self, incoming: usize) {
        let needed = self.len + incoming;
        debug_assert!(needed <= BYTE_CHANNEL_CAPACITY_BYTES);
        let new_cap = needed
            .next_power_of_two()
            .clamp(BYTE_CHANNEL_HEAP_INITIAL_BYTES, BYTE_CHANNEL_CAPACITY_BYTES);
        debug_assert!(new_cap.is_power_of_two());
        debug_assert!(new_cap >= needed);

        let mut next = Box::<[u8]>::new_uninit_slice(new_cap);
        if self.len > 0 {
            let old = self.buf();
            let first = (old.len() - self.head).min(self.len);
            next[..first].copy_from_slice(&old[self.head..self.head + first]);
            let second = self.len - first;
            if second > 0 {
                next[first..self.len].copy_from_slice(&old[..second]);
            }
        }
        self.heap = Some(next);
        self.head = 0;
        self.init_end = self.len;
    }

    fn write_slice(&mut self, src: &[u8]) -> usize {
        let take = src.len().min(self.available_space());
        if take == 0 {
            return 0;
        }
        if self.len == 0 {
            self.head = 0;
        }
        if self.len + take > self.cap() {
            self.grow_for(take);
        }
        let cap = self.cap();
        let tail = (self.head + self.len) & (cap - 1);
        let first = (cap - tail).min(take);
        let (buf, init_end) = self.buf_mut_and_init();
        write_uninit_slice(&mut buf[tail..tail + first], &src[..first]);
        if tail <= *init_end {
            *init_end = (*init_end).max(tail + first);
        }
        let second = take - first;
        if second > 0 {
            write_uninit_slice(&mut buf[..second], &src[first..take]);
            *init_end = (*init_end).max(second);
        }
        self.len += take;
        self.total_written = self.total_written.wrapping_add(take as u64);
        debug_assert!(self.len <= BYTE_CHANNEL_CAPACITY_BYTES);
        take
    }

    fn write_with(&mut self, max_len: usize, mut fill: impl FnMut(&mut [u8])) -> usize {
        let take = max_len.min(self.available_space());
        if take == 0 {
            return 0;
        }
        if self.len == 0 {
            self.head = 0;
        }
        if self.len + take > self.cap() {
            self.grow_for(take);
        }
        let cap = self.cap();
        let tail = (self.head + self.len) & (cap - 1);
        let first = (cap - tail).min(take);
        let (buf, init_end) = self.buf_mut_and_init();
        fill(Self::ensure_init_segment(buf, init_end, tail, tail + first));
        let second = take - first;
        if second > 0 {
            fill(Self::ensure_init_segment(buf, init_end, 0, second));
        }
        self.len += take;
        self.total_written = self.total_written.wrapping_add(take as u64);
        debug_assert!(self.len <= BYTE_CHANNEL_CAPACITY_BYTES);
        take
    }

    fn read_into(&mut self, dst: &mut [u8]) -> usize {
        let take = dst.len().min(self.len);
        if take == 0 {
            return 0;
        }
        let cap = self.cap();
        let first = (cap - self.head).min(take);
        let buf = self.buf();
        // SAFETY: `self.head..self.head + first` is part of the `self.len`
        // unread bytes written by `write_slice` or `write_with`.
        let first_slice = unsafe { assume_init_slice(&buf[self.head..self.head + first]) };
        dst[..first].copy_from_slice(first_slice);
        let second = take - first;
        if second > 0 {
            // SAFETY: `0..second` is the wrapped tail of the `self.len` unread
            // bytes written by `write_slice` or `write_with`.
            let second_slice = unsafe { assume_init_slice(&buf[..second]) };
            dst[first..take].copy_from_slice(second_slice);
        }
        self.len -= take;
        self.total_read = self.total_read.wrapping_add(take as u64);
        if self.len == 0 {
            self.head = 0;
        } else {
            self.head = (self.head + take) & (cap - 1);
        }
        take
    }

    fn pop_bytes(&mut self, limit: usize) -> Option<Bytes> {
        let take = self.len.min(limit);
        if take == 0 {
            return None;
        }
        let cap = self.cap();
        let first = (cap - self.head).min(take);
        let second = take - first;
        let mut out = Vec::with_capacity(take);
        let buf = self.buf();
        // SAFETY: `self.head..self.head + first` is part of the `self.len`
        // unread bytes written by `write_slice` or `write_with`.
        out.extend_from_slice(unsafe { assume_init_slice(&buf[self.head..self.head + first]) });
        if second > 0 {
            // SAFETY: `0..second` is the wrapped tail of the `self.len` unread
            // bytes written by `write_slice` or `write_with`.
            out.extend_from_slice(unsafe { assume_init_slice(&buf[..second]) });
        }
        self.len -= take;
        self.total_read = self.total_read.wrapping_add(take as u64);
        if self.len == 0 {
            self.head = 0;
        } else {
            self.head = (self.head + take) & (cap - 1);
        }
        Some(Bytes::from(out))
    }

    fn peek_bytes(&self, limit: usize) -> Option<Bytes> {
        let take = self.len.min(limit);
        if take == 0 {
            return None;
        }
        let cap = self.cap();
        let first = (cap - self.head).min(take);
        let second = take - first;
        let mut out = Vec::with_capacity(take);
        let buf = self.buf();
        // SAFETY: `self.head..self.head + first` is part of the `self.len`
        // unread bytes written by `write_slice` or `write_with`.
        out.extend_from_slice(unsafe { assume_init_slice(&buf[self.head..self.head + first]) });
        if second > 0 {
            // SAFETY: `0..second` is the wrapped tail of the `self.len` unread
            // bytes written by `write_slice` or `write_with`.
            out.extend_from_slice(unsafe { assume_init_slice(&buf[..second]) });
        }
        Some(Bytes::from(out))
    }

    fn clear(&mut self) {
        self.total_read = self.total_read.wrapping_add(self.len as u64);
        self.head = 0;
        self.len = 0;
        self.heap = None;
        self.init_end = 0;
    }
}

struct WakerEntry {
    id: u64,
    waker: Waker,
}

/// Parked wakers for one direction of one channel.
///
/// The inline capacity covers the ordinary one-task-per-direction case
/// without allocating. It spills instead of panicking because the number
/// of parked tasks is guest-driven: a guest's threads can all block writing
/// to the same pipe.
struct WakerSet {
    inline: HeapVec<WakerEntry, BYTE_CHANNEL_WAKER_CAPACITY>,
    overflow: Option<Vec<WakerEntry>>,
    len: usize,
    next_id: u64,
}

impl WakerSet {
    const fn new() -> Self {
        Self {
            inline: HeapVec::new(),
            overflow: None,
            len: 0,
            next_id: 1,
        }
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        id
    }

    fn push(&mut self, entry: WakerEntry) {
        if let Some(overflow) = self.overflow.as_mut() {
            overflow.push(entry);
            self.len += 1;
            return;
        }
        match self.inline.push(entry) {
            Ok(()) => self.len += 1,
            Err(entry) => {
                self.overflow = Some(alloc::vec![entry]);
                self.len += 1;
            }
        }
    }

    /// Replace a previously registered waker in place by its ID, avoiding
    /// clones when the waker is unchanged.
    fn replace(&mut self, id: u64, waker: &Waker) -> bool {
        if let Some(overflow) = self.overflow.as_mut()
            && let Some(stored) = overflow.iter_mut().find(|entry| entry.id == id)
        {
            if !stored.waker.will_wake(waker) {
                stored.waker = waker.clone();
            }
            return true;
        }
        if let Some(stored) = self.inline.iter_mut().find(|entry| entry.id == id) {
            if !stored.waker.will_wake(waker) {
                stored.waker = waker.clone();
            }
            return true;
        }
        false
    }

    fn remove(&mut self, id: u64) {
        if let Some(overflow) = self.overflow.as_mut()
            && let Some(index) = overflow.iter().position(|entry| entry.id == id)
        {
            overflow.swap_remove(index);
            let drained = overflow.is_empty();
            if drained {
                self.overflow = None;
            }
            self.len -= 1;
            return;
        }
        if let Some(index) = self.inline.iter().position(|entry| entry.id == id) {
            self.inline.swap_remove(index);
            self.len -= 1;
        }
    }
}

const BYTE_SIGNAL_HAS_WAITERS: u64 = 1;
const BYTE_SIGNAL_GEN_SHIFT: u32 = 1;
const BYTE_SIGNAL_GEN_STEP: u64 = 1 << BYTE_SIGNAL_GEN_SHIFT;

/// Broadcast wake-up for one direction of one channel.
///
/// Every waiter re-reads the queue and the close flags for itself, so a
/// signal only says "the state may have moved": it releases every wait
/// armed before it and stores nothing for a wait armed after it.
struct ByteSignal {
    /// Bit 0 (`BYTE_SIGNAL_HAS_WAITERS`) is set whenever at least one waker is
    /// parked in `wakers`. Bits `63..1` store the monotonic broadcast
    /// generation incremented once per [`Self::notify_all`].
    state: AtomicU64,
    /// Incremented under `wakers` whenever [`Self::notify_all`] drains the
    /// entire waker set. A waiter whose registration epoch differs from
    /// `drain_epoch` knows its waker was already removed without locking.
    drain_epoch: AtomicU64,
    wakers: Mutex<WakerSet>,
}

impl ByteSignal {
    #[cfg(not(loom))]
    const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
            drain_epoch: AtomicU64::new(0),
            wakers: Mutex::new(WakerSet::new()),
        }
    }

    #[cfg(loom)]
    fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
            drain_epoch: AtomicU64::new(0),
            wakers: Mutex::new(WakerSet::new()),
        }
    }

    /// Samples the generation a new wait is armed at.
    fn arm(&self) -> u64 {
        self.state.load(Ordering::Acquire) >> BYTE_SIGNAL_GEN_SHIFT
    }

    /// Release every wait armed before this call and wake every parked
    /// waiter, each of which re-evaluates the channel for itself.
    fn notify_all(&self) {
        if !self.advance() {
            return;
        }
        let mut local_inline = HeapVec::<Waker, BYTE_CHANNEL_WAKER_CAPACITY>::new();
        let local_overflow: Option<Vec<WakerEntry>>;
        {
            let mut wakers = self.wakers.lock();
            self.state
                .fetch_and(!BYTE_SIGNAL_HAS_WAITERS, Ordering::Release);
            if wakers.len == 0 {
                return;
            }
            while let Some(entry) = wakers.inline.pop() {
                let _ = local_inline.push(entry.waker);
            }
            local_overflow = wakers.overflow.take();
            wakers.len = 0;
            self.drain_epoch.fetch_add(1, Ordering::Release);
        }
        for waker in local_inline {
            waker.wake();
        }
        if let Some(overflow) = local_overflow {
            for entry in overflow {
                entry.waker.wake();
            }
        }
    }

    /// Advance the generation and report whether anyone is parked.
    ///
    /// Both `advance` and `poll_notified` perform `AcqRel` RMWs on `self.state`,
    /// establishing a total modification order with no `SeqCst` fence.
    #[inline]
    fn advance(&self) -> bool {
        let prev = self.state.fetch_add(BYTE_SIGNAL_GEN_STEP, Ordering::AcqRel);
        prev & BYTE_SIGNAL_HAS_WAITERS != 0
    }

    fn poll_notified(&self, cx: &mut Context<'_>, wait: &mut SignalWait) -> Poll<()> {
        if self.complete_if_advanced(wait) {
            return Poll::Ready(());
        }
        let advanced = {
            let mut wakers = self.wakers.lock();
            let epoch = self.drain_epoch.load(Ordering::Relaxed);
            let mut existing_id = None;
            if let Some((id, registered_epoch)) = wait.registered
                && registered_epoch == epoch
                && wakers.replace(id, cx.waker())
            {
                existing_id = Some(id);
            }
            let (id, cur) = if let Some(id) = existing_id {
                (id, self.state.load(Ordering::Acquire))
            } else {
                let id = wakers.alloc_id();
                wakers.push(WakerEntry {
                    id,
                    waker: cx.waker().clone(),
                });
                wait.registered = Some((id, epoch));
                let cur = self
                    .state
                    .fetch_or(BYTE_SIGNAL_HAS_WAITERS, Ordering::AcqRel);
                (id, cur)
            };
            let generation = cur >> BYTE_SIGNAL_GEN_SHIFT;
            if generation != wait.observed {
                wait.observed = generation;
                wait.registered = None;
                wakers.remove(id);
                if wakers.len == 0 {
                    self.state
                        .fetch_and(!BYTE_SIGNAL_HAS_WAITERS, Ordering::Release);
                }
                true
            } else {
                false
            }
        };
        if advanced {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    /// Completes `wait` when a broadcast has landed since it was armed,
    /// re-arming it at the current generation so the caller's next test
    /// of the channel is covered by the next broadcast.
    fn complete_if_advanced(&self, wait: &mut SignalWait) -> bool {
        let generation = self.state.load(Ordering::Acquire) >> BYTE_SIGNAL_GEN_SHIFT;
        if generation == wait.observed {
            return false;
        }
        wait.observed = generation;
        self.remove_registered_waker(wait);
        true
    }

    fn remove_registered_waker(&self, wait: &mut SignalWait) {
        let Some((id, registered_epoch)) = wait.registered.take() else {
            return;
        };
        if self.drain_epoch.load(Ordering::Acquire) != registered_epoch {
            return;
        }
        let mut wakers = self.wakers.lock();
        if self.drain_epoch.load(Ordering::Relaxed) != registered_epoch {
            return;
        }
        wakers.remove(id);
        if wakers.len == 0 {
            self.state
                .fetch_and(!BYTE_SIGNAL_HAS_WAITERS, Ordering::Release);
        }
    }
}

/// Reusable wait on one signal: the generation it is armed at and the
/// `(waiter_id, drain_epoch)` token of any registration in `wakers`.
struct SignalWait {
    observed: u64,
    registered: Option<(u64, u64)>,
}

impl SignalWait {
    /// A wait armed on `signal` now, before the caller tests the channel.
    fn armed(signal: &ByteSignal) -> Self {
        Self::armed_at(signal.arm())
    }

    /// A wait armed at a generation the caller sampled before it tested
    /// the channel.
    const fn armed_at(observed: u64) -> Self {
        Self {
            observed,
            registered: None,
        }
    }
}

/// Producer half of a byte stream. Writers can be cloned — the channel
/// stays open as long as any cloned writer is alive; it closes once they
/// are all dropped.
pub struct ByteWriter {
    channel: Arc<ByteChannel>,
}

/// Consumer half of a byte stream. Clonable so multiple async tasks can
/// share the same byte feed — the underlying queue is already
/// MPMC-safe. Dropping the last clone closes the reader side.
pub struct ByteReader {
    channel: Arc<ByteChannel>,
}

pub struct ByteReadWait {
    channel: Arc<ByteChannel>,
    wait: SignalWait,
}

impl Drop for ByteReadWait {
    fn drop(&mut self) {
        self.channel
            .readable
            .remove_registered_waker(&mut self.wait);
    }
}

/// Reusable parking state for [`ByteWriter::poll_writable`],
/// [`ByteWriter::poll_write`], and [`ByteWriter::poll_write_slice`],
/// mirroring [`ByteReadWait`].
pub struct ByteWriteWait {
    channel: Arc<ByteChannel>,
    wait: SignalWait,
}

impl Drop for ByteWriteWait {
    fn drop(&mut self) {
        self.channel
            .writable
            .remove_registered_waker(&mut self.wait);
    }
}

pub fn byte_channel() -> (ByteWriter, ByteReader) {
    let channel = ByteChannel::new();
    (
        ByteWriter {
            channel: channel.clone(),
        },
        ByteReader { channel },
    )
}

/// Indicates that the peer has gone away. Writers see this when the reader
/// was dropped; readers see EOF as `Option::None` instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClosedPeer;

/// Outcome of a non-blocking [`ByteWriter::try_write`].
#[derive(Debug, PartialEq, Eq)]
pub enum TryWrite {
    /// The chunk was queued.
    Written,
    /// The ring lacks room for the full chunk. The chunk is returned untouched
    /// so the caller can park on writability and retry — nothing is dropped
    /// and nothing is reported as an error.
    Full(Bytes),
    /// The peer has gone away; the chunk will never be delivered.
    Closed,
}

/// Outcome of a non-blocking direct slice write ([`ByteWriter::try_write_slice`]
/// or [`ByteWriter::try_write_with`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TryWriteSlice {
    /// Copied `n` bytes directly into the channel ring (`n == 0` only when the
    /// caller offered zero bytes).
    Written(usize),
    /// The ring is completely full (`0` bytes of free capacity).
    Full,
    /// The peer has gone away.
    Closed,
}

/// Outcome of a non-blocking direct read into a caller buffer
/// ([`ByteReader::try_read_into`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TryReadInto {
    /// Copied `n` bytes directly into the destination slice (`n == 0` only
    /// when the caller offered an empty slice).
    Ready(usize),
    /// No bytes are currently buffered and at least one writer is still open.
    Pending,
    /// No bytes remain and the channel is closed.
    Eof,
}

impl Clone for ByteWriter {
    fn clone(&self) -> Self {
        // The separate closed flags publish EOF/peer-close visibility; these
        // counters only elect the last handle.
        let previous = self.channel.writer_handles.fetch_add(1, Ordering::Relaxed);
        assert!(
            previous != 0,
            "byte writer cloned after liveness reached zero"
        );
        Self {
            channel: self.channel.clone(),
        }
    }
}

impl Drop for ByteWriter {
    fn drop(&mut self) {
        let previous = self.channel.writer_handles.fetch_sub(1, Ordering::Relaxed);
        assert!(previous != 0, "byte writer handle count underflowed");
        if previous == 1 {
            self.channel.close_writer();
        }
    }
}

impl Clone for ByteReader {
    fn clone(&self) -> Self {
        // The separate closed flags publish EOF/peer-close visibility; these
        // counters only elect the last handle.
        let previous = self.channel.reader_handles.fetch_add(1, Ordering::Relaxed);
        assert!(
            previous != 0,
            "byte reader cloned after liveness reached zero"
        );
        Self {
            channel: self.channel.clone(),
        }
    }
}

impl Drop for ByteReader {
    fn drop(&mut self) {
        let previous = self.channel.reader_handles.fetch_sub(1, Ordering::Relaxed);
        assert!(previous != 0, "byte reader handle count underflowed");
        if previous == 1 {
            self.channel.close_reader();
        }
    }
}

impl ByteWriter {
    /// Reusable parking state for the poll-based write paths, armed now:
    /// create it before testing whether the channel can take a write.
    pub fn wait_state(&self) -> ByteWriteWait {
        ByteWriteWait {
            channel: self.channel.clone(),
            wait: SignalWait::armed(&self.channel.writable),
        }
    }

    /// Monotonic generation incremented whenever write readiness changes
    /// (a full ring frees capacity or either end closes).
    pub fn write_generation(&self) -> u64 {
        self.channel.writable.arm()
    }

    /// Parks until the writable signal advances past `wait`, without returning
    /// immediately on an already-writable level (for edge-triggered waits).
    pub fn poll_changed(&self, cx: &mut Context<'_>, wait: &mut ByteWriteWait) -> Poll<()> {
        self.channel.writable.poll_notified(cx, &mut wait.wait)
    }

    /// Push bytes to the consumer, parking the calling task while the ring is
    /// at capacity. Resolves once every byte is queued or the peer is gone.
    pub async fn write(&self, bytes: impl Into<Bytes>) -> Result<(), ClosedPeer> {
        let mut bytes = bytes.into();
        if self.channel.is_closed() {
            return Err(ClosedPeer);
        }
        if bytes.is_empty() {
            return Ok(());
        }
        let mut pending = match self.try_write_slice(&bytes) {
            TryWriteSlice::Written(n) if n == bytes.len() => return Ok(()),
            TryWriteSlice::Written(n) => {
                let _ = bytes.split_to(n);
                Some(bytes)
            }
            TryWriteSlice::Closed => return Err(ClosedPeer),
            TryWriteSlice::Full => Some(bytes),
        };
        let mut wait = self.wait_state();
        core::future::poll_fn(|cx| self.poll_write(cx, &mut wait, &mut pending)).await
    }

    /// Copy every byte of `src` into the channel without heap-allocating an
    /// intermediate `Bytes`, parking when the ring is full.
    pub async fn write_slice(&self, mut src: &[u8]) -> Result<(), ClosedPeer> {
        if self.channel.is_closed() {
            return Err(ClosedPeer);
        }
        if src.is_empty() {
            return Ok(());
        }
        match self.try_write_slice(src) {
            TryWriteSlice::Written(n) if n == src.len() => return Ok(()),
            TryWriteSlice::Written(n) => src = &src[n..],
            TryWriteSlice::Closed => return Err(ClosedPeer),
            TryWriteSlice::Full => {}
        }
        let mut wait = self.wait_state();
        core::future::poll_fn(|cx| {
            while !src.is_empty() {
                match self.poll_write_slice(cx, &mut wait, src) {
                    Poll::Ready(Ok(n)) => src = &src[n..],
                    Poll::Ready(Err(closed)) => return Poll::Ready(Err(closed)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            Poll::Ready(Ok(()))
        })
        .await
    }

    /// Non-blocking direct slice write that also returns the monotonic stream
    /// offset of the first byte written (captured atomically under the ring
    /// lock so out-of-band ancillary records align with the exact byte stream).
    pub fn try_write_slice_with_offset(&self, src: &[u8]) -> (TryWriteSlice, u64) {
        let (result, offset) = self.channel.queue.push_slice_if_open_with_offset(src);
        if matches!(result, TryWriteSlice::Written(n) if n > 0) {
            self.channel.readable.notify_all();
        }
        (result, offset)
    }

    /// Wakes every parked reader and advances the readable generation without
    /// pushing payload bytes (used for zero-length record messages or ancillary
    /// arrivals paired with this channel).
    pub fn notify_readable(&self) {
        self.channel.readable.notify_all();
    }

    /// Non-blocking direct slice write. Copies as many bytes from `src` as fit
    /// in the ring buffer right now without allocating.
    pub fn try_write_slice(&self, src: &[u8]) -> TryWriteSlice {
        if src.is_empty() {
            return if self.channel.is_closed() {
                TryWriteSlice::Closed
            } else {
                TryWriteSlice::Written(0)
            };
        }
        self.channel.push_slice(src)
    }

    /// Non-blocking zero-allocation write filled directly into the ring's
    /// writable segments by `fill`.
    ///
    /// `fill` is invoked once or twice (on ring wrap-around) with contiguous
    /// slices whose total length is at most `max_len` and at least `1` when
    /// [`TryWriteSlice::Written`] is returned for a non-zero `max_len`.
    pub fn try_write_with(&self, max_len: usize, fill: impl FnMut(&mut [u8])) -> TryWriteSlice {
        if max_len == 0 {
            return if self.channel.is_closed() {
                TryWriteSlice::Closed
            } else {
                TryWriteSlice::Written(0)
            };
        }
        self.channel.push_with(max_len, fill)
    }

    /// Poll-driven direct slice push for synchronous poll contexts (such as
    /// WASI component stream consumers). Copies as many bytes as fit into the
    /// ring without allocating, returning `Poll::Pending` only when the ring
    /// is completely full.
    pub fn poll_write_slice(
        &self,
        cx: &mut Context<'_>,
        wait: &mut ByteWriteWait,
        src: &[u8],
    ) -> Poll<Result<usize, ClosedPeer>> {
        if src.is_empty() {
            return if self.channel.is_closed() {
                Poll::Ready(Err(ClosedPeer))
            } else {
                Poll::Ready(Ok(0))
            };
        }
        loop {
            match self.try_write_slice(src) {
                TryWriteSlice::Written(n) => return Poll::Ready(Ok(n)),
                TryWriteSlice::Closed => return Poll::Ready(Err(ClosedPeer)),
                TryWriteSlice::Full => {
                    match self.channel.writable.poll_notified(cx, &mut wait.wait) {
                        Poll::Ready(()) => continue,
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
        }
    }

    /// Non-blocking all-or-nothing push. Reports [`TryWrite::Full`] with the
    /// chunk handed back when the ring cannot fit the entire chunk.
    pub fn try_write(&self, bytes: impl Into<Bytes>) -> TryWrite {
        if self.channel.is_closed() {
            return TryWrite::Closed;
        }
        let bytes = bytes.into();
        if bytes.is_empty() {
            return TryWrite::Written;
        }
        match self.channel.push_all_bytes(bytes) {
            Ok(QueuePush::Pushed) => {
                self.channel.readable.notify_all();
                TryWrite::Written
            }
            Ok(QueuePush::Full(bytes)) => TryWrite::Full(bytes),
            Err(ClosedPeer) => TryWrite::Closed,
        }
    }

    /// Poll-driven push for synchronous poll contexts. Writes incrementally as
    /// room appears; on `Poll::Pending` the unwritten tail stays in `pending`
    /// and the task is registered for the next writability wakeup.
    pub fn poll_write(
        &self,
        cx: &mut Context<'_>,
        wait: &mut ByteWriteWait,
        pending: &mut Option<Bytes>,
    ) -> Poll<Result<(), ClosedPeer>> {
        loop {
            let Some(mut bytes) = pending.take() else {
                return Poll::Ready(Ok(()));
            };
            if bytes.is_empty() {
                return if self.channel.is_closed() {
                    Poll::Ready(Err(ClosedPeer))
                } else {
                    Poll::Ready(Ok(()))
                };
            }
            match self.try_write_slice(&bytes) {
                TryWriteSlice::Written(n) => {
                    if n == bytes.len() {
                        return Poll::Ready(Ok(()));
                    }
                    let _ = bytes.split_to(n);
                    *pending = Some(bytes);
                }
                TryWriteSlice::Closed => return Poll::Ready(Err(ClosedPeer)),
                TryWriteSlice::Full => {
                    *pending = Some(bytes);
                    match self.channel.writable.poll_notified(cx, &mut wait.wait) {
                        Poll::Ready(()) => continue,
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
        }
    }

    /// True when the ring has at least one byte of room, or the channel is
    /// closed and a write would fail outright rather than block.
    pub fn is_writable(&self) -> bool {
        self.channel.is_closed() || !self.channel.queue.is_full()
    }

    pub fn poll_writable(&self, cx: &mut Context<'_>, wait: &mut ByteWriteWait) -> Poll<()> {
        loop {
            if self.is_writable() {
                return Poll::Ready(());
            }
            match self.channel.writable.poll_notified(cx, &mut wait.wait) {
                Poll::Ready(()) => continue,
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    /// Await room in the ring without pushing anything, for adapters whose
    /// readiness pollable is separate from the write itself.
    pub async fn writable(&self) {
        if self.is_writable() {
            return;
        }
        let mut wait = self.wait_state();
        core::future::poll_fn(|cx| self.poll_writable(cx, &mut wait)).await;
    }

    /// Returns true once the reader has been dropped.
    pub fn is_reader_closed(&self) -> bool {
        self.channel.queue.is_reader_closed()
    }

    /// Resolves once the reader half is gone.
    ///
    /// A producer that parks on something other than this channel has
    /// no other way to learn that the consumer went away: it is not
    /// waiting on the queue, so the close that wakes writability wakes
    /// nothing it holds. A TCP bridge is one — it parks on a
    /// socket read with no deadline — and a bridge that never learns
    /// its channel is gone never ends, keeping the socket it reads from
    /// alive for the rest of the boot (#184).
    ///
    /// The wait is armed before the flag is tested, so a close between
    /// the two resolves it rather than being slept through.
    pub async fn reader_closed(&self) {
        let mut wait = self.wait_state();
        core::future::poll_fn(|cx| {
            loop {
                if self.is_reader_closed() {
                    return Poll::Ready(());
                }
                match self.channel.writable.poll_notified(cx, &mut wait.wait) {
                    Poll::Ready(()) => continue,
                    Poll::Pending => return Poll::Pending,
                }
            }
        })
        .await;
    }

    pub fn close(&self) {
        self.channel.close_writer();
    }
}

impl ByteReader {
    /// Reusable parking state for the poll-based read paths, armed now:
    /// create it before testing whether the channel is readable.
    pub fn wait_state(&self) -> ByteReadWait {
        self.wait_state_armed_at(self.channel.readable.arm())
    }

    /// Monotonic generation incremented whenever new bytes arrive or either
    /// end closes. Reads do not advance this counter.
    pub fn read_generation(&self) -> u64 {
        self.channel.readable.arm()
    }

    /// Parks until the readable signal advances past `wait`, without returning
    /// immediately on an already-readable level (for edge-triggered waits).
    pub fn poll_changed(
        &self,
        cx: &mut core::task::Context<'_>,
        wait: &mut ByteReadWait,
    ) -> core::task::Poll<()> {
        self.channel.readable.poll_notified(cx, &mut wait.wait)
    }

    fn wait_state_armed_at(&self, generation: u64) -> ByteReadWait {
        ByteReadWait {
            channel: self.channel.clone(),
            wait: SignalWait::armed_at(generation),
        }
    }

    /// Number of unread bytes currently buffered in the channel.
    pub fn buffered_len(&self) -> usize {
        self.channel.queue.buffered_len()
    }

    /// True while the shared stream still contains unread bytes.
    pub fn has_buffered_data(&self) -> bool {
        !self.channel.queue.is_empty()
    }

    /// True after the final writer closes, including while buffered data remains.
    pub fn is_writer_closed(&self) -> bool {
        self.channel.queue.is_writer_closed()
    }

    /// True after the reader side closes.
    pub fn is_reader_closed(&self) -> bool {
        self.channel.queue.is_reader_closed()
    }

    pub fn is_readable(&self) -> bool {
        !self.channel.queue.is_empty() || self.channel.is_closed()
    }

    pub fn poll_readable(
        &self,
        cx: &mut core::task::Context<'_>,
        wait: &mut ByteReadWait,
    ) -> core::task::Poll<()> {
        loop {
            if self.is_readable() {
                return core::task::Poll::Ready(());
            }
            match self.channel.readable.poll_notified(cx, &mut wait.wait) {
                core::task::Poll::Ready(()) => continue,
                core::task::Poll::Pending => return core::task::Poll::Pending,
            }
        }
    }

    /// Await unread bytes or channel closure without consuming from the ring.
    pub async fn readable(&self) {
        if self.is_readable() {
            return;
        }
        let mut wait = self.wait_state();
        core::future::poll_fn(|cx| self.poll_readable(cx, &mut wait)).await;
    }

    /// Non-blocking direct copy from the ring into `dst`, allocating nothing.
    pub fn try_read_into(&self, dst: &mut [u8]) -> TryReadInto {
        if dst.is_empty() {
            return TryReadInto::Ready(0);
        }
        // Observe closure before checking occupancy: a final write published
        // with Release before writer_closed is guaranteed visible to the
        // Acquire load of `buffered` if `closed` is already true.
        let closed = self.channel.is_closed();
        if self.channel.queue.buffered_len() == 0 {
            return if closed {
                TryReadInto::Eof
            } else {
                TryReadInto::Pending
            };
        }
        let read = self.channel.queue.read_into(dst);
        if read > 0 {
            self.channel.writable.notify_all();
            TryReadInto::Ready(read)
        } else if closed {
            TryReadInto::Eof
        } else {
            TryReadInto::Pending
        }
    }

    /// Poll-driven direct copy from the ring into `dst`, allocating nothing.
    ///
    /// Returns `Poll::Ready(0)` on EOF (or when `dst` is empty), `Poll::Ready(n)`
    /// with `1 <= n <= dst.len()` when bytes were copied, and `Poll::Pending`
    /// when the ring is empty and open.
    pub fn poll_read_into(
        &self,
        cx: &mut Context<'_>,
        wait: &mut ByteReadWait,
        dst: &mut [u8],
    ) -> Poll<usize> {
        if dst.is_empty() {
            return Poll::Ready(0);
        }
        loop {
            match self.try_read_into(dst) {
                TryReadInto::Ready(n) => return Poll::Ready(n),
                TryReadInto::Eof => return Poll::Ready(0),
                TryReadInto::Pending => {
                    match self.channel.readable.poll_notified(cx, &mut wait.wait) {
                        Poll::Ready(()) => continue,
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
        }
    }

    /// Await the next chunk. Returns `None` when every writer has been
    /// dropped and the ring is drained (EOF).
    pub async fn read(&self) -> Option<Bytes> {
        // Armed before the first pop; the parking state that carries the
        // wait is only built if that pop comes back empty, and re-arms
        // itself each time it completes, before the next pop.
        let armed = self.channel.readable.arm();
        let mut wait = None;
        loop {
            let closed = self.channel.is_closed();
            match self.channel.pop() {
                Some(bytes) => return Some(bytes),
                None => {
                    if closed || self.channel.is_closed() {
                        // Drain races: a writer might have enqueued right
                        // before the last liveness guard dropped.
                        return self.channel.pop();
                    }
                    let wait = wait.get_or_insert_with(|| self.wait_state_armed_at(armed));
                    core::future::poll_fn(|cx| {
                        self.channel.readable.poll_notified(cx, &mut wait.wait)
                    })
                    .await;
                }
            }
        }
    }

    /// Wakes every parked writer and advances the writable generation (used
    /// when a bounded sidecar queue paired with this channel frees capacity).
    pub fn notify_writable(&self) {
        self.channel.writable.notify_all();
    }

    /// Reads up to `limit` bytes while also returning the monotonic stream
    /// offset of the first byte returned.
    pub fn try_read_limit_with_offset(&self, limit: usize) -> (TryRead, u64) {
        if limit == 0 {
            return (TryRead::Ready(Bytes::new()), 0);
        }
        let closed = self.channel.is_closed();
        let popped = self.channel.queue.pop_limit_with_offset(limit);
        if popped.is_some() {
            self.channel.writable.notify_all();
        }
        match popped {
            Some((bytes, offset)) => (TryRead::Ready(bytes), offset),
            None if closed => (TryRead::Eof, 0),
            None => (TryRead::Pending, 0),
        }
    }

    /// Reads up to one default read chunk (`BYTE_CHANNEL_READ_CHUNK_BYTES`)
    /// while also returning the monotonic stream offset of the first byte.
    pub fn try_read_with_offset(&self) -> (TryRead, u64) {
        self.try_read_limit_with_offset(BYTE_CHANNEL_READ_CHUNK_BYTES)
    }

    /// Reads at most `limit` bytes while keeping the unconsumed tail in the
    /// shared ring. Duplicated read handles observe one byte stream.
    pub fn try_read_limit(&self, limit: usize) -> TryRead {
        if limit == 0 {
            return TryRead::Ready(Bytes::new());
        }
        // Observe closure before reading from the ring: a final write that
        // precedes closure must be visible to this pop before it can report EOF.
        let closed = self.channel.is_closed();
        let bytes = self.channel.queue.pop_limit(limit);
        if bytes.is_some() {
            self.channel.writable.notify_all();
        }
        match bytes {
            Some(bytes) => TryRead::Ready(bytes),
            None if closed => TryRead::Eof,
            None => TryRead::Pending,
        }
    }

    pub async fn read_limit(&self, limit: usize) -> Option<Bytes> {
        let mut wait = self.wait_state();
        core::future::poll_fn(|cx| {
            loop {
                match self.try_read_limit(limit) {
                    TryRead::Ready(bytes) => return Poll::Ready(Some(bytes)),
                    TryRead::Eof => return Poll::Ready(None),
                    TryRead::Pending => {
                        match self.channel.readable.poll_notified(cx, &mut wait.wait) {
                            Poll::Ready(()) => continue,
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                }
            }
        })
        .await
    }

    /// Peeks up to `limit` buffered bytes without consuming them from the channel.
    pub fn try_peek_limit(&self, limit: usize) -> TryRead {
        if limit == 0 {
            return TryRead::Ready(Bytes::new());
        }
        let closed = self.channel.is_closed();
        match self.channel.queue.peek_limit(limit) {
            Some(bytes) => TryRead::Ready(bytes),
            None if closed => TryRead::Eof,
            None => TryRead::Pending,
        }
    }

    /// Waits until bytes are available or the writer closes, then peeks up to
    /// `limit` bytes without consuming them.
    pub async fn peek_limit(&self, limit: usize) -> Option<Bytes> {
        let mut wait = self.wait_state();
        core::future::poll_fn(|cx| {
            loop {
                match self.try_peek_limit(limit) {
                    TryRead::Ready(bytes) => return Poll::Ready(Some(bytes)),
                    TryRead::Eof => return Poll::Ready(None),
                    TryRead::Pending => {
                        match self.channel.readable.poll_notified(cx, &mut wait.wait) {
                            Poll::Ready(()) => continue,
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                }
            }
        })
        .await
    }

    /// Non-blocking read: returns immediately available bytes or signals EOF /
    /// not-ready.
    pub fn try_read(&self) -> TryRead {
        let closed = self.channel.is_closed();
        match self.channel.pop() {
            Some(bytes) => TryRead::Ready(bytes),
            None if closed => TryRead::Eof,
            None => TryRead::Pending,
        }
    }

    pub fn poll_read(
        &self,
        cx: &mut core::task::Context<'_>,
        wait: &mut ByteReadWait,
    ) -> core::task::Poll<Option<Bytes>> {
        loop {
            let closed = self.channel.is_closed();
            match self.channel.pop() {
                Some(bytes) => return core::task::Poll::Ready(Some(bytes)),
                None => {
                    if closed || self.channel.is_closed() {
                        return core::task::Poll::Ready(self.channel.pop());
                    }
                    match self.channel.readable.poll_notified(cx, &mut wait.wait) {
                        core::task::Poll::Ready(()) => continue,
                        core::task::Poll::Pending => return core::task::Poll::Pending,
                    }
                }
            }
        }
    }

    pub fn close(&self) {
        self.channel.close_reader();
    }
}

pub enum TryRead {
    Ready(Bytes),
    Pending,
    Eof,
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc as StdArc;
    use alloc::vec::Vec;
    use core::future::Future;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::{Context, Poll};

    use bytes::Bytes;
    use futures::task::{ArcWake, waker};

    use super::{
        BYTE_CHANNEL_CAPACITY_BYTES, BYTE_CHANNEL_INLINE_BYTES, TryRead, TryReadInto, TryWrite,
        TryWriteSlice, byte_channel,
    };

    struct CountingWaker {
        wakes: AtomicUsize,
    }

    impl CountingWaker {
        fn new() -> StdArc<Self> {
            StdArc::new(Self {
                wakes: AtomicUsize::new(0),
            })
        }

        fn count(&self) -> usize {
            self.wakes.load(Ordering::SeqCst)
        }
    }

    impl ArcWake for CountingWaker {
        fn wake_by_ref(arc_self: &StdArc<Self>) {
            arc_self.wakes.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn fill_to_capacity(writer: &super::ByteWriter) {
        let block = alloc::vec![0xA5u8; 64 * 1024];
        let mut written = 0usize;
        while written < BYTE_CHANNEL_CAPACITY_BYTES {
            let step = (BYTE_CHANNEL_CAPACITY_BYTES - written).min(block.len());
            assert_eq!(
                writer.try_write_slice(&block[..step]),
                TryWriteSlice::Written(step),
                "ring should accept up to BYTE_CHANNEL_CAPACITY_BYTES"
            );
            written += step;
        }
        assert_eq!(writer.channel.queue.len(), BYTE_CHANNEL_CAPACITY_BYTES);
    }

    #[test]
    fn a_partial_reader_drains_a_concurrent_final_write_before_eof() {
        for _ in 0..100 {
            let (writer, reader) = byte_channel();
            std::thread::scope(|scope| {
                scope.spawn(move || {
                    assert_eq!(
                        writer.try_write(Bytes::from_static(b"tail")),
                        TryWrite::Written
                    );
                });
                let first = futures_lite::future::block_on(reader.read_limit(2));
                let second = futures_lite::future::block_on(reader.read_limit(2));
                assert_eq!(first.as_deref(), Some(&b"ta"[..]));
                assert_eq!(second.as_deref(), Some(&b"il"[..]));
                assert!(futures_lite::future::block_on(reader.read_limit(2)).is_none());
            });
        }
    }

    #[test]
    fn partial_reads_leave_one_tail_for_all_read_handles() {
        let (writer, reader) = byte_channel();
        let duplicate = reader.clone();
        assert_eq!(
            writer.try_write(Bytes::from_static(b"abcdef")),
            TryWrite::Written
        );
        assert!(matches!(reader.try_read_limit(2), TryRead::Ready(bytes) if bytes == b"ab"[..]));
        drop(writer);
        assert!(duplicate.is_writer_closed());
        assert!(duplicate.has_buffered_data());
        assert!(
            matches!(duplicate.try_read_limit(8), TryRead::Ready(bytes) if bytes == b"cdef"[..])
        );
        assert!(matches!(reader.try_read_limit(1), TryRead::Eof));
    }

    #[test]
    fn small_pingpong_transfers_stay_in_inline_ring_without_heap_spill() {
        let (writer, reader) = byte_channel();
        let mut dst = [0u8; 64];
        for round in 0..1024u32 {
            let mut msg = [0u8; 64];
            for (index, byte) in msg.iter_mut().enumerate() {
                *byte = (round as usize + index) as u8;
            }
            assert_eq!(writer.try_write_slice(&msg), TryWriteSlice::Written(64));
            assert_eq!(reader.try_read_into(&mut dst), TryReadInto::Ready(64));
            assert_eq!(dst, msg);
        }
        assert!(
            writer.channel.queue.ring.lock().heap.is_none(),
            "64-byte pingpong traffic must stay inside the inline ring"
        );
    }

    #[test]
    fn ring_grows_lazily_and_wraps_without_reordering_or_losing_bytes() {
        let (writer, reader) = byte_channel();
        let target_len = if cfg!(miri) {
            super::BYTE_CHANNEL_HEAP_INITIAL_BYTES * 3 + 123
        } else {
            BYTE_CHANNEL_CAPACITY_BYTES * 3 + 123
        };
        let seed = "中文日本語한국어-ring-wrap-".as_bytes();
        let mut pattern = Vec::with_capacity(target_len);
        while pattern.len() < target_len {
            let remaining = target_len - pattern.len();
            if pattern.is_empty() {
                pattern.extend_from_slice(&seed[..remaining.min(seed.len())]);
            } else {
                let copy = pattern.len().min(remaining);
                pattern.extend_from_within(..copy);
            }
        }
        let mut sent = 0usize;
        let mut received = Vec::with_capacity(pattern.len());
        let mut scratch = [0u8; 7919];

        // Interleave prime-sized writes and reads across inline -> heap growth
        // and multiple full ring wrap-arounds.
        while received.len() < pattern.len() {
            if sent < pattern.len() {
                let end = (sent + 13_337).min(pattern.len());
                match writer.try_write_slice(&pattern[sent..end]) {
                    TryWriteSlice::Written(n) => sent += n,
                    TryWriteSlice::Full => {}
                    TryWriteSlice::Closed => panic!("reader is still open"),
                }
            }
            match reader.try_read_into(&mut scratch) {
                TryReadInto::Ready(n) => received.extend_from_slice(&scratch[..n]),
                TryReadInto::Pending => {}
                TryReadInto::Eof => panic!("writer is still open"),
            }
        }
        assert_eq!(received, pattern);
    }

    #[test]
    fn peek_limit_reads_across_ring_wrap_without_consuming() {
        let (writer, reader) = byte_channel();
        // Advance `head` near the end of the inline ring so the next write wraps.
        let prefix = alloc::vec![b'x'; BYTE_CHANNEL_INLINE_BYTES - 16];
        assert_eq!(
            writer.try_write_slice(&prefix),
            TryWriteSlice::Written(prefix.len())
        );
        let mut drop_buf = alloc::vec![0u8; prefix.len() - 4];
        assert_eq!(
            reader.try_read_into(&mut drop_buf),
            TryReadInto::Ready(drop_buf.len())
        );
        // 4 'x' bytes remain near the end; push 32 bytes that wrap past 512.
        let payload = b"0123456789abcdef0123456789ABCDEF";
        assert_eq!(
            writer.try_write_slice(payload),
            TryWriteSlice::Written(payload.len())
        );
        let mut expected = alloc::vec![b'x'; 4];
        expected.extend_from_slice(payload);

        match reader.try_peek_limit(expected.len()) {
            TryRead::Ready(peeked) => assert_eq!(peeked.as_ref(), expected.as_slice()),
            _ => panic!("wrapped ring must peek all bytes without consuming"),
        }
        let mut actual = alloc::vec![0u8; expected.len()];
        assert_eq!(
            reader.try_read_into(&mut actual),
            TryReadInto::Ready(expected.len())
        );
        assert_eq!(actual, expected);
    }

    #[test]
    fn try_write_with_handles_ring_wrap_around() {
        let (writer, reader) = byte_channel();
        let pad = alloc::vec![0u8; BYTE_CHANNEL_INLINE_BYTES - 10];
        assert_eq!(
            writer.try_write_slice(&pad),
            TryWriteSlice::Written(pad.len())
        );
        let mut discard = alloc::vec![0u8; pad.len() - 2];
        assert_eq!(
            reader.try_read_into(&mut discard),
            TryReadInto::Ready(discard.len())
        );
        // 2 bytes left at offset 500; writing 20 bytes wraps across offset 512.
        let payload = b"ABCDEFGHIJKLMNOPQRST";
        let mut pos = 0usize;
        let result = writer.try_write_with(payload.len(), |dst| {
            dst.copy_from_slice(&payload[pos..pos + dst.len()]);
            pos += dst.len();
        });
        assert_eq!(result, TryWriteSlice::Written(payload.len()));
        assert_eq!(pos, payload.len());

        let mut out = [0u8; 22];
        assert_eq!(reader.try_read_into(&mut out), TryReadInto::Ready(22));
        assert_eq!(&out[..2], &[0u8; 2]);
        assert_eq!(&out[2..], payload);
    }

    #[test]
    fn try_write_with_initializes_uninit_inline_and_heap_segments() {
        let (writer, reader) = byte_channel();
        // Exercise `try_write_with` on a fresh uninitialized inline ring where
        // the callback reads every byte of `dst` before overwriting it.
        let mut observed_inline = 0usize;
        assert_eq!(
            writer.try_write_with(64, |dst| {
                for byte in dst.iter_mut() {
                    observed_inline += usize::from(*byte);
                    *byte = 0xAB;
                }
            }),
            TryWriteSlice::Written(64)
        );
        assert_eq!(observed_inline, 0);

        // Spill onto a fresh uninitialized heap ring and read `dst` inside `fill`.
        let mut observed_heap = 0usize;
        assert_eq!(
            writer.try_write_with(1024, |dst| {
                for byte in dst.iter_mut() {
                    observed_heap += usize::from(*byte);
                    *byte = 0xCD;
                }
            }),
            TryWriteSlice::Written(1024)
        );
        assert_eq!(observed_heap, 0);

        let mut out = alloc::vec![0u8; 1088];
        assert_eq!(reader.try_read_into(&mut out), TryReadInto::Ready(1088));
        assert!(out[..64].iter().all(|&b| b == 0xAB));
        assert!(out[64..].iter().all(|&b| b == 0xCD));
    }

    #[test]
    fn byte_channel_queue_is_bounded_to_kernel_capacity() {
        let (writer, _) = byte_channel();
        assert_eq!(writer.channel.queue.capacity(), BYTE_CHANNEL_CAPACITY_BYTES);
    }

    #[test]
    fn byte_channel_poll_read_uses_reusable_wait_state() {
        let (writer, reader) = byte_channel();
        let mut wait = reader.wait_state();

        futures_lite::future::block_on(writer.write(Bytes::from_static(b"poll")))
            .expect("reader is still open");
        drop(writer);

        let received = futures_lite::future::block_on(futures_lite::future::poll_fn(|cx| {
            reader.poll_read(cx, &mut wait)
        }))
        .expect("queued bytes should be delivered before EOF");

        assert_eq!(received.as_ref(), b"poll");
    }

    #[test]
    fn byte_channel_reports_readability_for_data_and_eof() {
        let (writer, reader) = byte_channel();

        assert!(!reader.is_readable());
        futures_lite::future::block_on(writer.write(Bytes::from_static(b"ready")))
            .expect("reader is still open");
        assert!(reader.is_readable());

        let received = futures_lite::future::block_on(reader.read())
            .expect("queued bytes should be delivered before EOF");
        assert_eq!(received.as_ref(), b"ready");
        assert!(!reader.is_readable());

        drop(writer);
        assert!(reader.is_readable());
        assert!(futures_lite::future::block_on(reader.read()).is_none());
    }

    #[test]
    fn byte_writer_close_reports_eof_after_queued_bytes() {
        let (writer, reader) = byte_channel();

        futures_lite::future::block_on(writer.write(Bytes::from_static(b"before-close")))
            .expect("reader is still open");
        writer.close();
        assert_eq!(
            futures_lite::future::block_on(writer.write(Bytes::from_static(b"after-close"))),
            Err(super::ClosedPeer)
        );

        let received = futures_lite::future::block_on(reader.read())
            .expect("queued bytes should be delivered before EOF");
        assert_eq!(received.as_ref(), b"before-close");
        assert!(futures_lite::future::block_on(reader.read()).is_none());
    }

    /// Polls `future` once with a no-op waker, reporting whether it finished.
    fn poll_pinned(future: core::pin::Pin<&mut impl core::future::Future<Output = ()>>) -> bool {
        let waker = core::task::Waker::noop();
        let mut context = core::task::Context::from_waker(waker);
        core::future::Future::poll(future, &mut context).is_ready()
    }

    /// A producer parked on something other than the queue still has
    /// to learn that the consumer went away (#184).
    #[test]
    fn a_writer_learns_that_its_reader_is_gone_while_parked_elsewhere() {
        let (writer, reader) = byte_channel();

        let mut closed = core::pin::pin!(writer.reader_closed());
        assert!(
            !poll_pinned(closed.as_mut()),
            "a live reader leaves the wait parked"
        );

        drop(reader);

        assert!(
            poll_pinned(closed.as_mut()),
            "dropping the reader must release a producer parked on the close"
        );
    }

    #[test]
    fn a_writer_that_asks_after_its_reader_is_gone_does_not_park() {
        let (writer, reader) = byte_channel();
        drop(reader);

        futures_lite::future::block_on(writer.reader_closed());
    }

    #[test]
    fn byte_reader_close_rejects_future_writes() {
        let (writer, reader) = byte_channel();

        reader.close();

        assert!(writer.is_reader_closed());
        assert_eq!(
            futures_lite::future::block_on(writer.write(Bytes::from_static(b"closed"))),
            Err(super::ClosedPeer)
        );
        assert!(reader.is_readable());
        assert!(futures_lite::future::block_on(reader.read()).is_none());
    }

    #[test]
    fn byte_channel_try_write_reports_full_at_capacity_without_losing_bytes() {
        let (writer, reader) = byte_channel();
        fill_to_capacity(&writer);

        assert!(!writer.is_writable());
        let rejected = match writer.try_write(Bytes::from_static(b"overflow")) {
            TryWrite::Full(bytes) => bytes,
            TryWrite::Written => panic!("a full channel must not accept another chunk"),
            TryWrite::Closed => panic!("the reader is still open"),
        };
        assert_eq!(rejected.as_ref(), b"overflow");
        assert_eq!(writer.channel.queue.len(), BYTE_CHANNEL_CAPACITY_BYTES);

        // One drain frees room, and the same bytes go in untouched.
        futures_lite::future::block_on(reader.read()).expect("queued bytes are available");
        assert!(writer.is_writable());
        assert_eq!(writer.try_write(rejected), TryWrite::Written);
    }

    #[test]
    fn byte_channel_writer_pends_at_capacity_and_resumes_after_a_drain() {
        let (writer, reader) = byte_channel();
        fill_to_capacity(&writer);

        let counter = CountingWaker::new();
        let waker = waker(counter.clone());
        let mut cx = Context::from_waker(&waker);
        let mut wait = writer.wait_state();
        let mut pending = Some(Bytes::from_static(b"parked"));

        assert!(
            writer
                .poll_write(&mut cx, &mut wait, &mut pending)
                .is_pending(),
            "a full channel must park the writer instead of panicking"
        );
        assert_eq!(counter.count(), 0);
        assert!(pending.is_some(), "the parked chunk must not be dropped");

        let drained =
            futures_lite::future::block_on(reader.read()).expect("queued bytes are available");
        assert_eq!(counter.count(), 1, "the drain must wake the parked writer");

        assert_eq!(
            writer.poll_write(&mut cx, &mut wait, &mut pending),
            Poll::Ready(Ok(()))
        );
        assert!(pending.is_none());

        // The parked chunk is delivered in order, after everything queued
        // before it.
        let mut received = Vec::new();
        drop(writer);
        while let Some(bytes) = futures_lite::future::block_on(reader.read()) {
            received.extend_from_slice(&bytes);
        }
        assert_eq!(
            drained.len() + received.len(),
            BYTE_CHANNEL_CAPACITY_BYTES + b"parked".len()
        );
        assert!(received.ends_with(b"parked"));
    }

    #[test]
    fn byte_channel_write_future_completes_after_the_reader_drains() {
        let (writer, reader) = byte_channel();
        fill_to_capacity(&writer);

        let counter = CountingWaker::new();
        let waker = waker(counter.clone());
        let mut cx = Context::from_waker(&waker);
        let mut write = core::pin::pin!(writer.write(Bytes::from_static(b"awaited")));

        assert!(write.as_mut().poll(&mut cx).is_pending());
        futures_lite::future::block_on(reader.read()).expect("queued bytes are available");
        assert!(counter.count() >= 1);
        assert_eq!(write.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
    }

    #[test]
    fn byte_channel_write_larger_than_ring_capacity_streams_without_deadlock() {
        let (writer, reader) = byte_channel();
        let target_len = if cfg!(miri) {
            BYTE_CHANNEL_CAPACITY_BYTES + 4096 + 37
        } else {
            BYTE_CHANNEL_CAPACITY_BYTES * 2 + 37
        };
        let mut seed = [0u8; 251];
        for (i, byte) in seed.iter_mut().enumerate() {
            *byte = i as u8;
        }
        let mut payload = Vec::with_capacity(target_len);
        while payload.len() < target_len {
            let remaining = target_len - payload.len();
            if payload.is_empty() {
                payload.extend_from_slice(&seed[..remaining.min(seed.len())]);
            } else {
                let copy = payload.len().min(remaining);
                payload.extend_from_within(..copy);
            }
        }
        let expected = payload.clone();

        std::thread::scope(|scope| {
            scope.spawn(move || {
                futures_lite::future::block_on(writer.write(Bytes::from(payload)))
                    .expect("reader drains the oversized write");
            });
            let mut got = Vec::with_capacity(expected.len());
            while let Some(chunk) = futures_lite::future::block_on(reader.read()) {
                got.extend_from_slice(&chunk);
            }
            assert_eq!(got, expected);
        });
    }

    #[test]
    fn byte_channel_does_not_lose_a_wakeup_when_a_drain_races_registration() {
        let (writer, reader) = byte_channel();
        fill_to_capacity(&writer);
        let signal = &writer.channel.writable;

        let counter = CountingWaker::new();
        let waker = waker(counter.clone());
        let mut cx = Context::from_waker(&waker);

        // Interleaving A: the drain broadcasts after the writer armed and
        // decided the queue was full but before the waker is registered.
        let mut wait = super::SignalWait::armed(signal);
        signal.notify_all();
        assert_eq!(
            counter.count(),
            0,
            "no waker is registered yet, so nothing can be woken"
        );
        assert_eq!(signal.poll_notified(&mut cx, &mut wait), Poll::Ready(()));

        // Interleaving B: the writer registers first, so the drain reaches
        // its waker and the following poll observes the new generation.
        assert!(signal.poll_notified(&mut cx, &mut wait).is_pending());
        signal.notify_all();
        assert_eq!(counter.count(), 1);
        assert_eq!(signal.poll_notified(&mut cx, &mut wait), Poll::Ready(()));

        // The same handshake end to end, driven by a real drain.
        let mut wait = writer.wait_state();
        let mut pending = Some(Bytes::from_static(b"raced"));
        assert!(
            writer
                .poll_write(&mut cx, &mut wait, &mut pending)
                .is_pending()
        );
        futures_lite::future::block_on(reader.read()).expect("queued bytes are available");
        assert_eq!(counter.count(), 2);
        assert_eq!(
            writer.poll_write(&mut cx, &mut wait, &mut pending),
            Poll::Ready(Ok(())),
            "the broadcast raised by the drain must be observed"
        );
        assert!(pending.is_none());
    }

    #[test]
    fn byte_channel_wakes_every_parked_writer() {
        let (writer, reader) = byte_channel();
        let second = writer.clone();
        fill_to_capacity(&writer);

        let first_counter = CountingWaker::new();
        let first_waker = waker(first_counter.clone());
        let mut first_cx = Context::from_waker(&first_waker);
        let mut first_wait = writer.wait_state();
        let mut first_pending = Some(Bytes::from_static(b"first"));

        let second_counter = CountingWaker::new();
        let second_waker = waker(second_counter.clone());
        let mut second_cx = Context::from_waker(&second_waker);
        let mut second_wait = second.wait_state();
        let mut second_pending = Some(Bytes::from_static(b"second"));

        assert!(
            writer
                .poll_write(&mut first_cx, &mut first_wait, &mut first_pending)
                .is_pending()
        );
        assert!(
            second
                .poll_write(&mut second_cx, &mut second_wait, &mut second_pending)
                .is_pending()
        );

        futures_lite::future::block_on(reader.read()).expect("queued bytes are available");

        assert_eq!(first_counter.count(), 1);
        assert_eq!(second_counter.count(), 1);
    }

    #[test]
    fn a_closing_writer_completes_every_parked_reader() {
        let (writer, reader) = byte_channel();
        let second = reader.clone();

        let first_counter = CountingWaker::new();
        let first_waker = waker(first_counter.clone());
        let mut first_cx = Context::from_waker(&first_waker);
        let mut first_wait = reader.wait_state();

        let second_counter = CountingWaker::new();
        let second_waker = waker(second_counter.clone());
        let mut second_cx = Context::from_waker(&second_waker);
        let mut second_wait = second.wait_state();

        assert!(
            reader
                .poll_read(&mut first_cx, &mut first_wait)
                .is_pending()
        );
        assert!(
            second
                .poll_read(&mut second_cx, &mut second_wait)
                .is_pending()
        );

        drop(writer);

        assert_eq!(first_counter.count(), 1, "the close wakes the first reader");
        assert_eq!(
            second_counter.count(),
            1,
            "the close wakes the second reader"
        );
        assert_eq!(
            reader.poll_read(&mut first_cx, &mut first_wait),
            Poll::Ready(None)
        );
        assert_eq!(
            second.poll_read(&mut second_cx, &mut second_wait),
            Poll::Ready(None)
        );
    }

    #[test]
    fn a_write_wakes_every_parked_reader() {
        let (writer, reader) = byte_channel();
        let second = reader.clone();

        let first_counter = CountingWaker::new();
        let first_waker = waker(first_counter.clone());
        let mut first_cx = Context::from_waker(&first_waker);
        let mut first_wait = reader.wait_state();

        let second_counter = CountingWaker::new();
        let second_waker = waker(second_counter.clone());
        let mut second_cx = Context::from_waker(&second_waker);
        let mut second_wait = second.wait_state();

        assert!(
            reader
                .poll_readable(&mut first_cx, &mut first_wait)
                .is_pending()
        );
        assert!(
            second
                .poll_readable(&mut second_cx, &mut second_wait)
                .is_pending()
        );

        assert_eq!(
            writer.try_write(Bytes::from_static(b"one")),
            TryWrite::Written
        );

        assert_eq!(first_counter.count(), 1, "the write wakes the first reader");
        assert_eq!(
            second_counter.count(),
            1,
            "the write wakes the second reader"
        );
        assert_eq!(
            reader.poll_read(&mut first_cx, &mut first_wait),
            Poll::Ready(Some(Bytes::from_static(b"one")))
        );
        assert!(
            second
                .poll_read(&mut second_cx, &mut second_wait)
                .is_pending(),
            "the chunk is gone, so the second reader parks again"
        );
    }

    #[test]
    fn byte_channel_parked_writer_observes_a_closing_reader() {
        let (writer, reader) = byte_channel();
        fill_to_capacity(&writer);

        let counter = CountingWaker::new();
        let waker = waker(counter.clone());
        let mut cx = Context::from_waker(&waker);
        let mut wait = writer.wait_state();
        let mut pending = Some(Bytes::from_static(b"orphaned"));

        assert!(
            writer
                .poll_write(&mut cx, &mut wait, &mut pending)
                .is_pending()
        );

        reader.close();

        assert_eq!(counter.count(), 1, "closing must wake parked writers");
        assert_eq!(
            writer.poll_write(&mut cx, &mut wait, &mut pending),
            Poll::Ready(Err(super::ClosedPeer))
        );
    }

    #[test]
    fn byte_channel_parked_writer_observes_a_dropped_reader() {
        let (writer, reader) = byte_channel();
        fill_to_capacity(&writer);

        let counter = CountingWaker::new();
        let waker = waker(counter.clone());
        let mut cx = Context::from_waker(&waker);
        let mut wait = writer.wait_state();
        let mut pending = Some(Bytes::from_static(b"orphaned"));

        assert!(
            writer
                .poll_write(&mut cx, &mut wait, &mut pending)
                .is_pending()
        );

        drop(reader);

        assert_eq!(counter.count(), 1);
        assert_eq!(
            writer.poll_write(&mut cx, &mut wait, &mut pending),
            Poll::Ready(Err(super::ClosedPeer))
        );
        assert!(
            writer.is_writable(),
            "a closed channel never parks a writer"
        );
    }

    #[test]
    fn byte_channel_poll_writable_tracks_queue_occupancy() {
        let (writer, reader) = byte_channel();
        let mut wait = writer.wait_state();
        let counter = CountingWaker::new();
        let waker = waker(counter.clone());
        let mut cx = Context::from_waker(&waker);

        assert_eq!(writer.poll_writable(&mut cx, &mut wait), Poll::Ready(()));
        fill_to_capacity(&writer);
        assert!(writer.poll_writable(&mut cx, &mut wait).is_pending());

        futures_lite::future::block_on(reader.read()).expect("queued bytes are available");
        assert_eq!(writer.poll_writable(&mut cx, &mut wait), Poll::Ready(()));
    }

    #[test]
    fn byte_channel_write_survives_more_parked_waiters_than_inline_capacity() {
        let (writer, reader) = byte_channel();
        fill_to_capacity(&writer);

        let waiters = super::BYTE_CHANNEL_WAKER_CAPACITY + 4;
        let mut counters = Vec::new();
        let mut wakers = Vec::new();
        let mut waits = Vec::new();
        let mut pendings = Vec::new();
        for _ in 0..waiters {
            let counter = CountingWaker::new();
            wakers.push(waker(counter.clone()));
            counters.push(counter);
            waits.push(writer.wait_state());
            pendings.push(Some(Bytes::from_static(b"crowd")));
        }

        for index in 0..waiters {
            let mut cx = Context::from_waker(&wakers[index]);
            assert!(
                writer
                    .poll_write(&mut cx, &mut waits[index], &mut pendings[index])
                    .is_pending(),
                "waiter {index} should park on the full channel"
            );
        }

        futures_lite::future::block_on(reader.read()).expect("queued bytes are available");

        for (index, counter) in counters.iter().enumerate() {
            assert_eq!(counter.count(), 1, "waiter {index} should have been woken");
        }
    }

    #[test]
    fn poll_read_into_parks_and_resumes_on_write_and_eof() {
        let (writer, reader) = byte_channel();
        let mut wait = reader.wait_state();
        let counter = CountingWaker::new();
        let waker = waker(counter.clone());
        let mut cx = Context::from_waker(&waker);
        let mut buf = [0u8; 16];

        assert!(
            reader
                .poll_read_into(&mut cx, &mut wait, &mut buf)
                .is_pending()
        );
        assert_eq!(writer.try_write_slice(b"direct"), TryWriteSlice::Written(6));
        assert_eq!(counter.count(), 1);
        assert_eq!(
            reader.poll_read_into(&mut cx, &mut wait, &mut buf),
            Poll::Ready(6)
        );
        assert_eq!(&buf[..6], b"direct");

        assert!(
            reader
                .poll_read_into(&mut cx, &mut wait, &mut buf)
                .is_pending()
        );
        drop(writer);
        assert_eq!(counter.count(), 2);
        assert_eq!(
            reader.poll_read_into(&mut cx, &mut wait, &mut buf),
            Poll::Ready(0)
        );
    }
}
