//! Virtqueues in both ring layouts.
//!
//! [`VirtQueue`] is the single queue type every driver uses. The ring
//! layout is a device capability discovered during feature negotiation,
//! not a compile-time choice, so the queue wraps a private [`Ring`] enum
//! whose two variants — the split ring of virtio 1.0 and the packed ring
//! of virtio 1.1 — implement the same private [`RingOps`] contract. The
//! public surface is identical either way, so no driver, and no backend
//! that instantiates a driver, is duplicated per layout.
//!
//! Concurrency contract: a `VirtQueue` is a single-owner structure. Every
//! mutating entry point takes `&mut self`, so callers serialise access
//! through whatever lock owns the queue (an async mutex for the request
//! queues, a spin mutex for the per-CPU transmit rings). Nothing inside
//! the queue takes a lock of its own, and completions may be drained by
//! whichever task wins that lock — the queue never assumes the task that
//! submitted a chain is the task that reaps it.

mod packed;
mod slots;
mod split;
#[cfg(test)]
mod tests;

pub(crate) use slots::{
    ControlSlots, Lend, Part, ResponseSpan, ResponseWindow, SlotPool, control_slots,
    exchange_blocking,
};

use core::alloc::Layout;
use core::sync::atomic::{AtomicU16, Ordering};

use alloc::boxed::Box;
use helios_hal::io::{IoError, IoResult};
use helios_hal::iommu::DmaAccess;

use helios_hal::dma::{DeviceAddress, DmaBuffer, DmaError, DmaMemory};

use crate::bus::DeviceBus;
use crate::features::NegotiatedFeatures;
use crate::resume::ReinitError;
use crate::transport::VirtioTransport;

use packed::PackedRing;
use split::SplitRing;

/// What a device may do with memory it both reads and writes: rings, and
/// every buffer whose direction is not one-way.
pub(crate) const READ_WRITE: DmaAccess = DmaAccess::READ.union(DmaAccess::WRITE);

/// The DMA buffer type a transport's bus hands out.
pub type TransportBuffer<T> =
    <<<T as VirtioTransport>::Bus as DeviceBus>::DmaPool as DmaMemory>::Buffer;

/// The foreign-mapping guard type a transport's bus hands out.
pub type TransportForeignMapping<T> =
    <<<T as VirtioTransport>::Bus as DeviceBus>::DmaPool as DmaMemory>::ForeignMapping;

/// Both ring layouts use 16-byte descriptors, so one indirect table
/// stride covers both.
pub(crate) const DESCRIPTOR_BYTES: usize = 16;

/// Shortest chain that is worth pushing into an indirect table. A single
/// buffer already fits in one ring descriptor, so indirecting it would
/// only add a level of device-side indirection.
const INDIRECT_MIN_CHAIN: usize = 2;

/// Upper bound on the buffers one submission may carry, independent of
/// the per-queue limit. Bounds the stack scratch every submission uses.
pub const MAX_CHAIN_BUFFERS: usize = 16;

const NO_ID: u16 = u16::MAX;

/// Failures that come from the queue itself rather than from the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VirtqueueError {
    #[error("virtqueue size {0} is not a non-zero power of two")]
    InvalidSize(u16),
    #[error("virtqueue chain limit {0} exceeds the {MAX_CHAIN_BUFFERS}-buffer submission bound")]
    InvalidChainLimit(u16),
    #[error("a descriptor chain must carry at least one non-empty buffer")]
    EmptyChain,
    #[error("descriptor chain of {actual} buffers exceeds this queue's limit of {limit}")]
    ChainTooLong { actual: usize, limit: usize },
    #[error("virtqueue has no room for a chain of {needed} descriptors")]
    Full { needed: usize },
    #[error("virtqueue ring memory could not be allocated")]
    RingAllocation,
    #[error("{bytes} bytes at {address:#x} are not reachable by the device")]
    Unreachable { address: usize, bytes: usize },
    #[error("the device's memory refused the buffer: {0}")]
    Memory(DmaError),
    #[error("a control slot holds {capacity} bytes and the request needs {needed}")]
    ControlSlotOverflow { needed: usize, capacity: usize },
    #[error("a descriptor chain lists a readable buffer after a writable one")]
    ReadableAfterWritable,
    #[error("a chain names bytes up to {end} of lent buffer {buffer}, which holds {len}")]
    LentOutOfRange {
        buffer: usize,
        end: usize,
        len: usize,
    },
    #[error("this queue did not negotiate VIRTIO_F_RING_RESET")]
    ResetUnsupported,
    #[error("the device completed descriptor {id}, which is not a chain in flight on this queue")]
    UnexpectedUsedId { id: u32 },
    #[error("the device published a completion while no chain was in flight")]
    SpuriousCompletion,
    #[error("the queue stopped after the device broke the used-ring contract")]
    Faulted,
}

impl From<VirtqueueError> for IoError {
    fn from(error: VirtqueueError) -> Self {
        match error {
            VirtqueueError::InvalidSize(_) | VirtqueueError::InvalidChainLimit(_) => {
                Self::Unsupported
            }
            VirtqueueError::EmptyChain => Self::DeviceFault,
            VirtqueueError::ChainTooLong { .. }
            | VirtqueueError::ControlSlotOverflow { .. }
            | VirtqueueError::LentOutOfRange { .. } => Self::OutOfBounds,
            VirtqueueError::ReadableAfterWritable => Self::DeviceFault,
            VirtqueueError::Full { .. } => Self::DeviceFault,
            VirtqueueError::RingAllocation | VirtqueueError::Unreachable { .. } => {
                Self::DeviceFault
            }
            VirtqueueError::Memory(error) => Self::from(error),
            VirtqueueError::ResetUnsupported => Self::Unsupported,
            VirtqueueError::UnexpectedUsedId { .. }
            | VirtqueueError::SpuriousCompletion
            | VirtqueueError::Faulted => Self::DeviceFault,
        }
    }
}

/// One buffer of a descriptor chain, already translated to a device
/// address.
#[derive(Clone, Copy)]
pub(crate) struct ChainEntry {
    addr: u64,
    len: u32,
    writable: bool,
}

/// Free descriptor identifiers, handed out first-in first-out.
///
/// FIFO order is what makes VIRTIO_F_IN_ORDER expressible: the feature
/// requires the driver to consume the descriptor table in ring order,
/// and a queue whose completions arrive in submission order returns its
/// identifiers to the tail in exactly the order they were taken from the
/// head, so the pool stays sequential on its own.
struct IdPool {
    next: Box<[u16]>,
    head: u16,
    tail: u16,
    free: u16,
}

impl IdPool {
    fn new(size: u16) -> Self {
        let mut next: Box<[u16]> = (0..size).map(|index| index + 1).collect();
        next[usize::from(size - 1)] = NO_ID;
        Self {
            next,
            head: 0,
            tail: size - 1,
            free: size,
        }
    }

    fn reset(&mut self) {
        let size = self.next.len();
        for (index, slot) in self.next.iter_mut().enumerate() {
            *slot = u16::try_from(index + 1).unwrap_or(NO_ID);
        }
        self.next[size - 1] = NO_ID;
        self.head = 0;
        self.tail = u16::try_from(size - 1).unwrap_or(NO_ID);
        self.free = u16::try_from(size).unwrap_or(u16::MAX);
    }

    fn available(&self) -> u16 {
        self.free
    }

    /// The identifier the next allocation will hand out.
    fn peek(&self) -> u16 {
        self.head
    }

    fn allocate(&mut self) -> Option<u16> {
        if self.free == 0 {
            return None;
        }
        let id = self.head;
        self.head = self.next[usize::from(id)];
        if self.head == NO_ID {
            self.tail = NO_ID;
        }
        self.free -= 1;
        Some(id)
    }

    fn release(&mut self, id: u16) {
        assert!(
            usize::from(id) < self.next.len(),
            "virtqueue descriptor {id} is outside the pool"
        );
        self.next[usize::from(id)] = NO_ID;
        if self.tail == NO_ID {
            self.head = id;
        } else {
            self.next[usize::from(self.tail)] = id;
        }
        self.tail = id;
        self.free += 1;
    }
}

/// Which chain heads the device currently owns, one bit per identifier.
///
/// The used ring is device-writable memory, so an identifier read from
/// it is a claim, not a fact. Every completion is checked against this
/// set before the identifier pool or a ring's shadow state is touched.
struct InFlightHeads {
    bits: Box<[u64]>,
}

impl InFlightHeads {
    fn new(size: u16) -> Self {
        Self {
            bits: alloc::vec![0_u64; usize::from(size).div_ceil(64)].into_boxed_slice(),
        }
    }

    fn clear(&mut self) {
        self.bits.fill(0);
    }

    /// How many chain heads the device owns.
    fn count(&self) -> usize {
        self.bits
            .iter()
            .map(|word| word.count_ones() as usize)
            .sum()
    }

    #[cfg(test)]
    fn contains(&self, id: u16) -> bool {
        self.bits[usize::from(id) / 64] & (1 << (id % 64)) != 0
    }

    fn insert(&mut self, id: u16) {
        let word = &mut self.bits[usize::from(id) / 64];
        assert!(
            *word & (1 << (id % 64)) == 0,
            "virtqueue handed out descriptor {id} while it is still in flight"
        );
        *word |= 1 << (id % 64);
    }

    /// Removes `id` from the set, reporting whether it was a member.
    fn remove(&mut self, id: u32, size: u16) -> bool {
        if id >= u32::from(size) {
            return false;
        }
        let word = &mut self.bits[(id / 64) as usize];
        let bit = 1_u64 << (id % 64);
        let present = *word & bit != 0;
        *word &= !bit;
        present
    }
}

/// In-flight chain identifiers in submission order.
///
/// Only maintained when VIRTIO_F_IN_ORDER is negotiated, where it is what
/// lets the driver expand a batched completion — one used entry standing
/// for several chains — back into the individual chains.
struct OrderFifo {
    ids: Box<[u16]>,
    head: usize,
    len: usize,
}

impl OrderFifo {
    /// A `capacity` of zero builds a FIFO nothing may be pushed into,
    /// which is what a queue without VIRTIO_F_IN_ORDER wants.
    fn new(capacity: u16) -> Self {
        Self {
            ids: alloc::vec![0_u16; usize::from(capacity)].into_boxed_slice(),
            head: 0,
            len: 0,
        }
    }

    fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }

    fn push(&mut self, id: u16) {
        assert!(
            self.len < self.ids.len(),
            "virtqueue submission order overflow"
        );
        let slot = (self.head + self.len) % self.ids.len();
        self.ids[slot] = id;
        self.len += 1;
    }

    fn front(&self) -> Option<u16> {
        (self.len != 0).then(|| self.ids[self.head])
    }

    fn pop_front(&mut self) -> Option<u16> {
        if self.len == 0 {
            return None;
        }
        let id = self.ids[self.head];
        self.head = (self.head + 1) % self.ids.len();
        self.len -= 1;
        Some(id)
    }

    /// Zero-based distance of `id` from the front, or `None` when the
    /// identifier is not in flight.
    fn position(&self, id: u16) -> Option<usize> {
        (0..self.len).find(|offset| self.ids[(self.head + offset) % self.ids.len()] == id)
    }
}

/// One pre-allocated indirect descriptor table per queue slot.
///
/// The table for chain identifier `id` is always slot `id`, so a
/// submission never has to allocate: the head descriptor points at its
/// own slot and the chain is written there.
struct IndirectTables<B: DmaBuffer> {
    memory: B,
    stride: usize,
    entries: usize,
}

impl<B: DmaBuffer> IndirectTables<B> {
    fn table_ptr(&self, id: u16) -> *mut u8 {
        let offset = usize::from(id) * self.stride;
        assert!(
            offset + self.stride <= self.memory.len(),
            "indirect table {id} is outside the queue's table memory"
        );
        // SAFETY: `offset + self.stride <= self.memory.len()` was just
        // checked, so `offset` stays within the resident DMA buffer.
        unsafe { self.memory.as_ptr().add(offset) }
    }

    fn table_addr(&self, id: u16) -> u64 {
        self.memory.device_address().get() + (usize::from(id) * self.stride) as u64
    }

    fn entries(&self) -> usize {
        self.entries
    }
}

/// The in-order completion batch currently being handed out one chain at
/// a time.
#[derive(Clone, Copy, Default)]
struct InOrderBatch {
    remaining: u16,
    final_len: u32,
}

/// Per-queue state both ring layouts share.
struct RingCore<B: DmaBuffer> {
    size: u16,
    chain_limit: usize,
    features: NegotiatedFeatures,
    ids: IdPool,
    /// The chain heads the device owns right now.
    in_flight: InFlightHeads,
    /// Total writable bytes of each in-flight chain. VIRTIO_F_IN_ORDER
    /// lets a device report a batch of completions with a single used
    /// entry, in which case the spec defines the skipped buffers as
    /// having been used completely — which is exactly this length.
    ///
    /// Empty unless the feature was negotiated: nothing else reads it,
    /// and a queue that cannot receive a batched completion should not
    /// carry the table that decodes one.
    writable_len: Box<[u32]>,
    order: OrderFifo,
    batch: InOrderBatch,
    indirect: Option<IndirectTables<B>>,
    /// Ring entries published since the last notification decision.
    num_added: u16,
}

impl<B: DmaBuffer> RingCore<B> {
    fn new<P>(
        dma: &P,
        size: u16,
        chain_limit: u16,
        features: NegotiatedFeatures,
    ) -> Result<Self, VirtqueueError>
    where
        P: DmaMemory<Buffer = B>,
    {
        let chain_limit = usize::from(chain_limit);
        let indirect = if features.indirect() && chain_limit >= INDIRECT_MIN_CHAIN {
            let stride = chain_limit * DESCRIPTOR_BYTES;
            let layout = Layout::from_size_align(stride * usize::from(size), DESCRIPTOR_BYTES)
                .map_err(|_| VirtqueueError::RingAllocation)?;
            Some(IndirectTables {
                memory: dma
                    .allocate_resident(layout, DmaAccess::READ)
                    .map_err(|_| VirtqueueError::RingAllocation)?,
                stride,
                entries: chain_limit,
            })
        } else {
            None
        };

        // Submission-order bookkeeping only exists to decode a batched
        // VIRTIO_F_IN_ORDER completion.
        let order_capacity = if features.in_order() { size } else { 0 };
        Ok(Self {
            size,
            chain_limit,
            features,
            ids: IdPool::new(size),
            in_flight: InFlightHeads::new(size),
            writable_len: alloc::vec![0_u32; usize::from(order_capacity)].into_boxed_slice(),
            order: OrderFifo::new(order_capacity),
            batch: InOrderBatch::default(),
            indirect,
            num_added: 0,
        })
    }

    fn clear(&mut self) {
        self.ids.reset();
        self.in_flight.clear();
        self.order.clear();
        self.batch = InOrderBatch::default();
        self.num_added = 0;
        self.writable_len.fill(0);
    }

    /// Whether a chain of `buffers` descriptors should be pushed into
    /// this queue's indirect table.
    fn use_indirect(&self, buffers: usize) -> bool {
        self.indirect.is_some() && buffers >= INDIRECT_MIN_CHAIN
    }

    /// Ring descriptors a chain of `buffers` buffers consumes: one for
    /// an indirect table, otherwise one per buffer.
    fn descriptors_needed(&self, buffers: usize) -> usize {
        if self.use_indirect(buffers) {
            1
        } else {
            buffers
        }
    }

    fn check_chain(&self, chain: &[ChainEntry]) -> Result<(), VirtqueueError> {
        if chain.is_empty() {
            return Err(VirtqueueError::EmptyChain);
        }
        if chain.len() > self.chain_limit {
            return Err(VirtqueueError::ChainTooLong {
                actual: chain.len(),
                limit: self.chain_limit,
            });
        }
        Ok(())
    }

    /// Takes the head the device named in a used element out of the
    /// in-flight set, before any other queue state changes.
    ///
    /// `id` is the raw value the device wrote: a split used element
    /// carries 32 bits, so narrowing it first would let an out-of-range
    /// identifier alias a live one.
    fn complete_head(&mut self, id: u32) -> Result<u16, VirtqueueError> {
        if !self.in_flight.remove(id, self.size) {
            return Err(VirtqueueError::UnexpectedUsedId { id });
        }
        Ok(id as u16)
    }

    fn record_chain(&mut self, id: u16, chain: &[ChainEntry]) {
        self.in_flight.insert(id);
        if !self.features.in_order() {
            return;
        }
        self.writable_len[usize::from(id)] = chain
            .iter()
            .filter(|entry| entry.writable)
            .map(|entry| entry.len)
            .fold(0_u32, u32::saturating_add);
        self.order.push(id);
    }

    /// Opens an in-order completion batch that the device reported with a
    /// single used entry naming `final_id`, bounded by `max_chains` (the
    /// device-announced pending count on split rings, or `in_flight.count()`
    /// on packed rings).
    fn begin_in_order_batch(
        &mut self,
        final_id: u32,
        final_len: u32,
        max_chains: usize,
    ) -> Result<(), VirtqueueError> {
        let chains = u16::try_from(final_id)
            .ok()
            .and_then(|id| self.order.position(id))
            .ok_or(VirtqueueError::UnexpectedUsedId { id: final_id })?;
        let batch_len = chains + 1;
        if batch_len > max_chains {
            return Err(VirtqueueError::SpuriousCompletion);
        }
        self.batch = InOrderBatch {
            remaining: u16::try_from(batch_len).unwrap_or(u16::MAX),
            final_len,
        };
        Ok(())
    }

    /// Hands out the next chain of the open in-order batch.
    fn next_in_order_completion(&mut self) -> (u16, u32) {
        let id = self
            .order
            .pop_front()
            .expect("virtqueue in-order batch outlived its submissions");
        self.batch.remaining -= 1;
        let len = if self.batch.remaining == 0 {
            self.batch.final_len
        } else {
            // virtio 1.2 §2.7.9: buffers the device skipped over inside a
            // batch are defined to have been used completely.
            self.writable_len[usize::from(id)]
        };
        (id, len)
    }
}

/// Read-only lock-free view of a virtqueue's device-written used ring.
///
/// Paired with an atomic cursor snapshot from [`VirtQueue::used_cursor_bits`],
/// this lets an idle-polling processor check whether interrupts are already
/// suppressed and no new completion has arrived without acquiring the ring's
/// spin mutex.
#[derive(Clone, Copy)]
pub struct UsedRingView {
    kind: UsedRingViewKind,
}

#[derive(Clone, Copy)]
enum UsedRingViewKind {
    Split {
        used_idx: *const u16,
    },
    Packed {
        descriptors: *const packed::PackedDescriptor,
        size: u16,
    },
}

// SAFETY: `UsedRingView` only carries read-only pointers into a resident DMA
// ring buffer; callers uphold the lifetime precondition on `poll_idle`.
unsafe impl Send for UsedRingView {}
// SAFETY: `UsedRingView` performs only read-only volatile loads against
// device-written DMA memory.
unsafe impl Sync for UsedRingView {}

impl UsedRingView {
    const fn split(used_idx: *const u16) -> Self {
        Self {
            kind: UsedRingViewKind::Split { used_idx },
        }
    }

    const fn packed(descriptors: *const packed::PackedDescriptor, size: u16) -> Self {
        Self {
            kind: UsedRingViewKind::Packed { descriptors, size },
        }
    }

    /// Returns `true` only when `cursor_bits` indicates interrupts are already
    /// suppressed AND the device-written used ring shows no completion beyond
    /// the driver cursor encoded in `cursor_bits`.
    ///
    /// # Safety
    ///
    /// The [`VirtQueue`] this view was created from must still be alive so its
    /// resident DMA ring buffer remains valid.
    #[inline]
    pub unsafe fn poll_idle(&self, cursor_bits: u32) -> bool {
        match self.kind {
            UsedRingViewKind::Split { used_idx } => {
                if (cursor_bits >> 16) == 0 {
                    return false;
                }
                let expected = (cursor_bits & 0xffff) as u16;
                // SAFETY: caller guarantees the owning `VirtQueue` is alive,
                // and `used_idx` points to the 2-byte-aligned `used.idx` slot.
                let device_used =
                    unsafe { AtomicU16::from_ptr(used_idx.cast_mut()) }.load(Ordering::Relaxed);
                device_used == expected
            }
            UsedRingViewKind::Packed { descriptors, size } => {
                if (cursor_bits >> 17) == 0 {
                    return false;
                }
                let used_wrap = ((cursor_bits >> 16) & 1) != 0;
                let next_used = (cursor_bits & 0xffff) as u16;
                if next_used >= size {
                    return false;
                }
                // SAFETY: caller guarantees the owning `VirtQueue` is alive and
                // `next_used < size`, so `desc` points inside the resident ring.
                let desc = unsafe { descriptors.add(usize::from(next_used)) };
                // SAFETY: `desc` points to a valid `PackedDescriptor` inside the
                // resident ring; `flags` is 2-byte aligned at offset 14.
                let flags_ptr = unsafe { core::ptr::addr_of!((*desc).flags) };
                // SAFETY: `flags_ptr` points to the 2-byte-aligned, device-written
                // `flags` field inside the resident descriptor ring.
                let flags =
                    unsafe { AtomicU16::from_ptr(flags_ptr.cast_mut()) }.load(Ordering::Relaxed);
                !packed::is_used(flags, used_wrap)
            }
        }
    }
}

/// Operations both ring layouts implement.
trait RingOps<T: VirtioTransport>: Sized {
    fn new(
        transport: &T,
        index: u16,
        size: u16,
        chain_limit: u16,
        features: NegotiatedFeatures,
    ) -> Result<Self, VirtqueueError>;

    /// Writes one chain into the ring and returns its identifier.
    ///
    /// `publish` asks for the chain to be made visible to the device
    /// immediately; a deferred submission leaves that to [`RingOps::publish`].
    fn submit(&mut self, chain: &[ChainEntry], publish: bool) -> Result<u16, VirtqueueError>;

    /// Makes every chain submitted since the last publication visible.
    fn publish(&mut self);

    /// Reaps the next completion. A used element that does not name a chain
    /// in flight is a device fault, reported before any queue state
    /// changes.
    fn pop_used(&mut self) -> Result<Option<(u16, u32)>, VirtqueueError>;

    /// Whether the device has published a completion the driver has not
    /// taken yet.
    ///
    /// Read-only, so an interrupt handler can ask it about a queue it
    /// holds only briefly, without draining anything.
    fn has_pending_used(&self) -> bool;

    fn used_ring_view(&self) -> UsedRingView;

    fn used_cursor_bits(&self) -> u32;

    /// Suppresses device completion interrupts while the owning processor
    /// is actively running or idle-polling, and stops republishing
    /// `used_event` on every popped completion.
    fn suppress_interrupts(&mut self);

    /// Re-enables device completion interrupts, issues a full store-load
    /// fence, and reports whether a completion is already pending in the
    /// used ring.
    fn enable_interrupts_and_check_used(&mut self) -> bool;

    /// Whether completion interrupts are currently suppressed on this ring.
    fn interrupts_suppressed(&self) -> bool;

    fn should_notify(&self) -> bool;

    /// The VIRTIO_F_NOTIFICATION_DATA payload for the current ring
    /// position.
    fn notification_data(&self, index: u16) -> u32;

    fn clear_added(&mut self);

    fn available(&self) -> usize;

    /// Whether a chain of `buffers` buffers fits in the ring right now.
    fn has_room_for(&self, buffers: usize) -> bool;

    fn next_id(&self) -> u16;

    /// Chains the device owns right now.
    fn in_flight_chains(&self) -> usize;

    /// Drops every in-flight chain and re-programs the device-side queue
    /// after a [`VirtioTransport::reset_queue`].
    fn reprogram(&mut self, transport: &T, index: u16);
}

/// The ring layout this queue negotiated.
enum Ring<T: VirtioTransport> {
    Split(SplitRing<T>),
    Packed(PackedRing<T>),
}

impl<T: VirtioTransport> Ring<T> {
    fn submit(&mut self, chain: &[ChainEntry], publish: bool) -> Result<u16, VirtqueueError> {
        match self {
            Self::Split(ring) => ring.submit(chain, publish),
            Self::Packed(ring) => ring.submit(chain, publish),
        }
    }

    fn publish(&mut self) {
        match self {
            Self::Split(ring) => ring.publish(),
            Self::Packed(ring) => ring.publish(),
        }
    }

    fn pop_used(&mut self) -> Result<Option<(u16, u32)>, VirtqueueError> {
        match self {
            Self::Split(ring) => ring.pop_used(),
            Self::Packed(ring) => ring.pop_used(),
        }
    }

    fn has_pending_used(&self) -> bool {
        match self {
            Self::Split(ring) => ring.has_pending_used(),
            Self::Packed(ring) => ring.has_pending_used(),
        }
    }

    fn used_ring_view(&self) -> UsedRingView {
        match self {
            Self::Split(ring) => ring.used_ring_view(),
            Self::Packed(ring) => ring.used_ring_view(),
        }
    }

    fn used_cursor_bits(&self) -> u32 {
        match self {
            Self::Split(ring) => ring.used_cursor_bits(),
            Self::Packed(ring) => ring.used_cursor_bits(),
        }
    }

    fn suppress_interrupts(&mut self) {
        match self {
            Self::Split(ring) => ring.suppress_interrupts(),
            Self::Packed(ring) => ring.suppress_interrupts(),
        }
    }

    fn enable_interrupts_and_check_used(&mut self) -> bool {
        match self {
            Self::Split(ring) => ring.enable_interrupts_and_check_used(),
            Self::Packed(ring) => ring.enable_interrupts_and_check_used(),
        }
    }

    fn interrupts_suppressed(&self) -> bool {
        match self {
            Self::Split(ring) => ring.interrupts_suppressed(),
            Self::Packed(ring) => ring.interrupts_suppressed(),
        }
    }

    fn should_notify(&self) -> bool {
        match self {
            Self::Split(ring) => ring.should_notify(),
            Self::Packed(ring) => ring.should_notify(),
        }
    }

    fn notification_data(&self, index: u16) -> u32 {
        match self {
            Self::Split(ring) => ring.notification_data(index),
            Self::Packed(ring) => ring.notification_data(index),
        }
    }

    fn clear_added(&mut self) {
        match self {
            Self::Split(ring) => ring.clear_added(),
            Self::Packed(ring) => ring.clear_added(),
        }
    }

    fn available(&self) -> usize {
        match self {
            Self::Split(ring) => ring.available(),
            Self::Packed(ring) => ring.available(),
        }
    }

    fn has_room_for(&self, buffers: usize) -> bool {
        match self {
            Self::Split(ring) => ring.has_room_for(buffers),
            Self::Packed(ring) => ring.has_room_for(buffers),
        }
    }

    fn next_id(&self) -> u16 {
        match self {
            Self::Split(ring) => ring.next_id(),
            Self::Packed(ring) => ring.next_id(),
        }
    }

    fn in_flight_chains(&self) -> usize {
        match self {
            Self::Split(ring) => ring.in_flight_chains(),
            Self::Packed(ring) => ring.in_flight_chains(),
        }
    }

    fn reprogram(&mut self, transport: &T, index: u16) {
        match self {
            Self::Split(ring) => ring.reprogram(transport, index),
            Self::Packed(ring) => ring.reprogram(transport, index),
        }
    }
}

/// The depth to program `index` at: the smaller of what the device
/// offers and what the driver asked for.
///
/// A device that presents no queue at `index` reports a maximum of
/// zero, and a maximum that is not a power of two contradicts the ring
/// layout. Both are bring-up faults that name a device the driver
/// cannot drive, rather than sizes to round into range.
pub(crate) fn negotiated_queue_size<T: VirtioTransport>(
    transport: &T,
    index: u16,
    wanted: u16,
) -> IoResult<u16> {
    let size = transport.queue_max_size(index).min(wanted);
    if size == 0 || !size.is_power_of_two() {
        return Err(IoError::Unsupported);
    }
    Ok(size)
}

/// A virtqueue in whichever layout the device and driver agreed on.
pub struct VirtQueue<T: VirtioTransport> {
    index: u16,
    /// Descriptors, and so the identifiers a chain can be headed by; a
    /// re-initialisation checks the device still offers a queue this deep.
    size: u16,
    features: NegotiatedFeatures,
    ring: Ring<T>,
    /// Set when the device broke the used-ring contract. A faulted queue
    /// reaps and accepts nothing more until it is reset: the ring state
    /// can no longer be trusted to match what the device owns.
    faulted: bool,
}

impl<T: VirtioTransport> VirtQueue<T> {
    /// Waits for `token`'s completion on a bring-up path and clears the
    /// interrupt that completion raised.
    ///
    /// For the one moment a driver may spin on a ring: before the
    /// executor exists, on the bootstrap processor, asking the device
    /// what it is. The wait is the sub-microsecond descriptor completion
    /// §4 allows a spin for; what makes the helper worth sharing is the
    /// acknowledgement, which is the half that is easy to leave out and
    /// impossible to notice here. Nothing on this path waits on an
    /// interrupt, so a status register left set costs the bring-up
    /// nothing at all. It costs everything afterwards: a virtio-mmio line
    /// is edge-triggered, so a line that was raised and never lowered
    /// cannot rise again, and every asynchronous request the driver
    /// makes once the executor is running parks on an interrupt that can
    /// no longer arrive (#336).
    ///
    /// Clearing whatever else is set costs nothing here: a configuration
    /// change needs a device model somebody has already changed, and this
    /// runs before the driver has told anybody the device exists.
    ///
    /// # Panics
    ///
    /// When the device completes a token other than `token`: on a
    /// bring-up path the driver has exactly one request outstanding, so
    /// any other completion is a device answering a request nobody made.
    ///
    /// # Errors
    ///
    /// [`IoError::DeviceFault`] when the device completes an identifier
    /// that is not in flight, which includes every identifier but `token`
    /// that the single outstanding request could be confused with.
    pub fn reap_blocking(&mut self, transport: &T, token: u16) -> IoResult<u32> {
        let written = loop {
            match self.pop_used_with_len()? {
                Some((completed, written)) => {
                    assert_eq!(
                        completed, token,
                        "a virtio device answered a bring-up request that was never issued"
                    );
                    break written;
                }
                None => core::hint::spin_loop(),
            }
        };
        transport.ack_interrupt();
        Ok(written)
    }

    /// Allocates and programs one virtqueue.
    ///
    /// `chain_limit` is the longest descriptor chain the owning driver
    /// will ever submit on this queue. It bounds the pre-allocated
    /// indirect tables, so a queue that only ever carries single buffers
    /// allocates none at all, and a longer chain is rejected instead of
    /// silently overrunning a table.
    pub fn new(
        transport: &T,
        index: u16,
        size: u16,
        chain_limit: u16,
        features: NegotiatedFeatures,
    ) -> IoResult<Self> {
        if size == 0 || !size.is_power_of_two() {
            return Err(VirtqueueError::InvalidSize(size).into());
        }
        if chain_limit == 0 || usize::from(chain_limit) > MAX_CHAIN_BUFFERS {
            return Err(VirtqueueError::InvalidChainLimit(chain_limit).into());
        }

        let ring = if features.packed() {
            Ring::Packed(PackedRing::new(
                transport,
                index,
                size,
                chain_limit,
                features,
            )?)
        } else {
            Ring::Split(SplitRing::new(
                transport,
                index,
                size,
                chain_limit,
                features,
            )?)
        };

        Ok(Self {
            index,
            size,
            features,
            ring,
            faulted: false,
        })
    }

    /// Descriptors in the ring, which is how many chains it holds at
    /// once and how many identifiers a chain can be headed by.
    pub fn size(&self) -> u16 {
        self.size
    }

    /// Submits the chain `parts` describes, staging its control bytes in
    /// the slot of the identifier it will be headed by, and makes it
    /// available to the device immediately.
    ///
    /// Returns the identifier and where the response bytes will be.
    /// `lent` is what the [`Part::LentRead`] and [`Part::LentWrite`] parts
    /// name.
    ///
    /// # Safety
    ///
    /// The caller owns the slot of [`VirtQueue::next_free_descriptor`]:
    /// no chain headed by it is in flight and no reply of an earlier chain
    /// headed by it is still being read. Under the queue lock that is the
    /// completion table reporting the identifier idle.
    pub(crate) unsafe fn submit_parts<L: Lend>(
        &mut self,
        transport: &T,
        slots: &ControlSlots<TransportBuffer<T>>,
        parts: &[Part<'_>],
        lent: &mut L,
    ) -> IoResult<(u16, ResponseSpan)> {
        let mut chain = [ChainEntry {
            addr: 0,
            len: 0,
            writable: false,
        }; MAX_CHAIN_BUFFERS];
        self.ensure_driven()?;
        let head = self.ring.next_id();
        // SAFETY: the caller owns the slot of the next identifier, which
        // is `head`.
        let (used, span) =
            unsafe { slots.stage(transport.bus().dma(), head, parts, lent, &mut chain)? };
        let token = self.ring.submit(&chain[..used], true)?;
        assert_eq!(
            token, head,
            "the ring headed a chain by a different identifier than it announced"
        );
        Ok((token, span))
    }

    /// Chains the device owns right now.
    ///
    /// A chain stays counted from its submission until its completion is
    /// popped, so this is what a quiesce waits to reach zero.
    pub(crate) fn in_flight_chains(&self) -> usize {
        self.ring.in_flight_chains()
    }

    /// Re-programs the queue on a device that was reset, at the memory it
    /// already has, with fresh indices and every identifier back in the
    /// pool.
    ///
    /// The device has dropped the queue along with everything else, so
    /// this needs neither [`VIRTIO_F_RING_RESET`] nor a per-queue reset
    /// register, and it works on both ring layouts. The caller has
    /// renegotiated the features first and sets `DRIVER_OK` after the
    /// last queue.
    ///
    /// Chains still in flight are abandoned: the device that owned them
    /// is gone. A queue the driver drains to a stop first (a request
    /// queue) is expected to have none, which is a contract this asserts;
    /// use [`VirtQueue::reinitialize_discarding`] for a queue whose
    /// in-flight chains are posted receive buffers.
    ///
    /// # Panics
    ///
    /// When a chain is still in flight. The caller quiesced the device, so
    /// one that remains means a request was submitted after that.
    ///
    /// # Errors
    ///
    /// [`ReinitError::QueueShrunk`] when the device no longer offers a
    /// queue as deep as this one: the ring memory cannot be programmed
    /// at a smaller size.
    ///
    /// [`VIRTIO_F_RING_RESET`]: crate::transport::VirtioFeatures::RING_RESET
    pub(crate) fn reinitialize(&mut self, transport: &T) -> Result<(), ReinitError> {
        assert_eq!(
            self.in_flight_chains(),
            0,
            "virtio queue {} was re-initialised with requests still in flight",
            self.index
        );
        self.reinitialize_discarding(transport)
    }

    /// [`VirtQueue::reinitialize`] for a queue whose in-flight chains are
    /// receive buffers the device owned: they are dropped, and the caller
    /// posts its pool again from its own records.
    pub(crate) fn reinitialize_discarding(&mut self, transport: &T) -> Result<(), ReinitError> {
        let offered = transport.queue_max_size(self.index);
        if offered < self.size {
            return Err(ReinitError::QueueShrunk {
                device: transport.device_type(),
                queue: self.index,
                size: self.size,
                offered,
            });
        }
        self.ring.reprogram(transport, self.index);
        self.faulted = false;
        Ok(())
    }

    /// The features this queue was built with.
    pub fn features(&self) -> NegotiatedFeatures {
        self.features
    }

    /// Submits one chain of read-only buffers followed by writable ones
    /// and makes it available to the device immediately.
    pub fn submit(
        &mut self,
        transport: &T,
        inputs: &[&[u8]],
        outputs: &mut [&mut [u8]],
    ) -> IoResult<u16> {
        let mut chain = [ChainEntry {
            addr: 0,
            len: 0,
            writable: false,
        }; MAX_CHAIN_BUFFERS];
        let used = build_chain(transport, inputs, outputs, &mut chain)?;
        self.ensure_driven()?;
        Ok(self.ring.submit(&chain[..used], true)?)
    }

    /// Stages one read-only buffer without publishing it.
    pub(crate) fn submit_read_only_deferred(
        &mut self,
        transport: &T,
        input: &[u8],
    ) -> IoResult<u16> {
        self.submit_deferred(transport, &[input], &mut [])
    }

    /// Stages a chain of read-only buffers without publishing it.
    pub(crate) fn submit_read_only_chain_deferred(
        &mut self,
        transport: &T,
        parts: &[&[u8]],
    ) -> IoResult<u16> {
        self.submit_deferred(transport, parts, &mut [])
    }

    /// Posts every buffer of a pool on a queue that was just
    /// re-programmed, and publishes them together.
    ///
    /// `buffer_for_token` records which buffer each descriptor identifier
    /// carries, which is the pairing a completion is decoded by. The pool
    /// is posted in order, so buffer `n` is the `n`th entry; whatever the
    /// device wrote into a buffer before the reset is overwritten by the
    /// next completion and never read.
    pub(crate) fn restock<'a>(
        &mut self,
        transport: &T,
        buffers: impl Iterator<Item = &'a mut [u8]>,
        buffer_for_token: &mut [u16],
    ) -> IoResult<()> {
        for (index, buffer) in buffers.enumerate() {
            let token = self.submit_output_deferred(transport, buffer)?;
            buffer_for_token[usize::from(token)] =
                u16::try_from(index).expect("a pool was built from a u16 count");
        }
        self.publish();
        Ok(())
    }

    /// Stages one writable buffer without publishing it.
    pub(crate) fn submit_output_deferred(
        &mut self,
        transport: &T,
        output: &mut [u8],
    ) -> IoResult<u16> {
        self.submit_deferred(transport, &[], &mut [output])
    }

    fn submit_deferred(
        &mut self,
        transport: &T,
        inputs: &[&[u8]],
        outputs: &mut [&mut [u8]],
    ) -> IoResult<u16> {
        let mut chain = [ChainEntry {
            addr: 0,
            len: 0,
            writable: false,
        }; MAX_CHAIN_BUFFERS];
        let used = build_chain(transport, inputs, outputs, &mut chain)?;
        self.ensure_driven()?;
        Ok(self.ring.submit(&chain[..used], false)?)
    }

    /// Makes every deferred submission visible to the device.
    pub(crate) fn publish(&mut self) {
        self.ring.publish();
    }

    /// Reaps the next completed chain, if any.
    /// Whether the device has published a completion nobody has taken.
    ///
    /// This is what lets an interrupt handler decide which queue pairs
    /// actually made progress, and therefore which processors to wake,
    /// without draining a ring that belongs to another CPU.
    pub fn has_pending_used(&self) -> bool {
        self.ring.has_pending_used()
    }

    /// Returns a lock-free read-only view of this queue's device-written used
    /// area, valid for the lifetime of `self`.
    pub fn used_ring_view(&self) -> UsedRingView {
        self.ring.used_ring_view()
    }

    /// Encodes this queue's current driver-side used cursor and interrupt
    /// suppression state for pairing with [`UsedRingView::poll_idle`].
    pub fn used_cursor_bits(&self) -> u32 {
        self.ring.used_cursor_bits()
    }

    /// Suppresses device completion interrupts while the owning processor
    /// is running or idle-polling, so completions consumed via `pop_used`
    /// do not republish `used_event` on every frame.
    pub fn suppress_interrupts(&mut self) {
        self.ring.suppress_interrupts();
    }

    /// Re-enables device completion interrupts, issues a `SeqCst` fence,
    /// and re-tests whether a completion is already pending in the ring.
    pub fn enable_interrupts_and_check_used(&mut self) -> bool {
        self.ring.enable_interrupts_and_check_used()
    }

    /// Whether completion interrupts are currently suppressed on this queue.
    pub fn interrupts_suppressed(&self) -> bool {
        self.ring.interrupts_suppressed()
    }

    /// Reaps the next completed chain.
    ///
    /// A completion naming an identifier that is out of range or not a
    /// chain in flight is a device fault: it is reported before any queue
    /// state changes, and the queue then refuses every further submission
    /// and completion until [`VirtQueue::reset`].
    pub fn pop_used(&mut self) -> IoResult<Option<u16>> {
        Ok(self.pop_used_with_len()?.map(|(id, _)| id))
    }

    /// Reaps the next completed chain together with the number of bytes
    /// the device wrote into it.
    ///
    /// Faults as [`VirtQueue::pop_used`] does.
    pub fn pop_used_with_len(&mut self) -> IoResult<Option<(u16, u32)>> {
        self.ensure_driven()?;
        self.ring.pop_used().map_err(|error| {
            self.faulted = true;
            error.into()
        })
    }

    /// Reaps every completed chain, handing each to `complete`.
    ///
    /// This is the entry point a task uses when it may be reaping work
    /// another task submitted: completions arrive in whatever order the
    /// device chose, and the caller routes each one by its identifier.
    ///
    /// Faults as [`VirtQueue::pop_used`] does; completions handed to
    /// `complete` before the fault stand.
    pub fn drain_used(&mut self, mut complete: impl FnMut(u16, u32)) -> IoResult<usize> {
        let mut drained = 0;
        while let Some((id, len)) = self.pop_used_with_len()? {
            complete(id, len);
            drained += 1;
        }
        Ok(drained)
    }

    /// Whether the device broke the used-ring contract and the queue
    /// stopped.
    pub fn is_faulted(&self) -> bool {
        self.faulted
    }

    fn ensure_driven(&self) -> Result<(), VirtqueueError> {
        if self.faulted {
            return Err(VirtqueueError::Faulted);
        }
        Ok(())
    }

    /// Kicks the device if it has not suppressed notifications.
    pub fn notify(&mut self, transport: &T) {
        if self.ring.should_notify() {
            if self.features.notification_data() {
                transport
                    .notify_queue_with_data(self.index, self.ring.notification_data(self.index));
            } else {
                transport.notify_queue(self.index);
            }
        }
        self.ring.clear_added();
    }

    /// Free descriptor slots left in the ring.
    pub fn available_descriptors(&self) -> usize {
        self.ring.available()
    }

    /// Whether a chain of `buffers` buffers can be submitted right now.
    ///
    /// A driver that keeps several requests in flight asks this before
    /// it submits, so a full ring parks the caller until a completion
    /// frees descriptors instead of turning back-pressure into an I/O
    /// error.
    pub fn has_room_for(&self, buffers: usize) -> bool {
        self.ring.has_room_for(buffers)
    }

    /// Device side, tests only: completes the chain `id` with `len`
    /// written bytes.
    ///
    /// The split layout addresses the used ring by its own index, so a
    /// driver test can play the device from a shared reference. The
    /// packed layout needs the ring position and wrap counter as well,
    /// and its tests drive [`PackedRing`] directly.
    #[cfg(test)]
    pub(crate) fn device_complete(&self, id: u16, len: u32) {
        match &self.ring {
            Ring::Split(ring) => ring.device_complete(id, len),
            Ring::Packed(_) => {
                panic!("a packed completion needs a ring position; drive PackedRing directly")
            }
        }
    }

    /// The identifier the next submission will be given.
    pub fn next_free_descriptor(&self) -> u16 {
        self.ring.next_id()
    }

    /// Resets this queue on the device side and re-programs it.
    ///
    /// Every chain still in flight is abandoned: after the device-side
    /// reset the device owns none of them, so the identifiers go back to
    /// the pool and the rings start from a clean state. Callers holding
    /// completion tokens must treat them as void afterwards.
    pub fn reset(&mut self, transport: &T) -> IoResult<()> {
        if !self.features.ring_reset() {
            return Err(VirtqueueError::ResetUnsupported.into());
        }
        transport.reset_queue(self.index)?;
        self.ring.reprogram(transport, self.index);
        self.faulted = false;
        Ok(())
    }

    /// Releases the queue on the device side and leaves it disabled.
    ///
    /// Drivers call this from their `Drop` because they, not the queue,
    /// own the transport the reset has to go through. Unlike
    /// [`VirtQueue::reset`] the queue is not re-programmed afterwards:
    /// the caller is about to free the ring memory, and re-enabling the
    /// queue would leave the device pointing at it. Without
    /// VIRTIO_F_RING_RESET there is no way to take the queue away from
    /// the device short of resetting the whole device, so the rings stay
    /// device-visible until the owning driver does that.
    pub fn shutdown(&mut self, transport: &T) {
        if !self.features.ring_reset() {
            return;
        }
        if let Err(error) = transport.reset_queue(self.index) {
            tracing::warn!(
                queue = self.index,
                ?error,
                "virtqueue could not be reset on teardown"
            );
        }
    }

    /// Plays the device side of a split-ring request: the bytes the
    /// driver made readable in chain `id`.
    #[cfg(test)]
    pub(crate) fn device_request(&self, id: u16) -> alloc::vec::Vec<u8> {
        let mut request = alloc::vec::Vec::new();
        for (addr, len, writable) in self.device_chain(id) {
            if writable {
                continue;
            }
            let len = usize::try_from(len).expect("descriptor length fits a usize");
            let ptr = crate::testing::dma_ptr_for(addr, len);
            // SAFETY: `dma_ptr_for` resolves the descriptor address back to the
            // driver's own live DMA buffer with preserved provenance.
            request.extend_from_slice(unsafe { core::slice::from_raw_parts(ptr, len) });
        }
        request
    }

    /// Plays the device side of a split-ring request: fills the writable
    /// buffers of chain `id` with `response`, and returns how many bytes
    /// were written.
    ///
    /// The status byte a device writes last is part of `response`, just as
    /// it is part of the chain.
    #[cfg(test)]
    pub(crate) fn device_respond(&self, id: u16, response: &[u8]) -> u32 {
        let mut written = 0;
        for (addr, len, writable) in self.device_chain(id) {
            if !writable {
                continue;
            }
            let len = usize::try_from(len).expect("descriptor length fits a usize");
            let take = core::cmp::min(len, response.len() - written);
            if take == 0 {
                break;
            }
            let ptr = crate::testing::dma_ptr_for(addr, take);
            // SAFETY: as in `device_request`; the buffer is writable
            // because the driver marked its descriptor writable.
            unsafe {
                core::slice::from_raw_parts_mut(ptr, take)
                    .copy_from_slice(&response[written..written + take]);
            }
            written += take;
        }
        u32::try_from(written).expect("device response length fits a u32")
    }

    /// Device side, tests only: the heads of the chains the device owns.
    #[cfg(test)]
    pub(crate) fn device_in_flight_heads(&self) -> alloc::vec::Vec<u16> {
        match &self.ring {
            Ring::Split(ring) => ring.device_in_flight_heads(),
            Ring::Packed(_) => {
                panic!("device_in_flight_heads drives the split ring")
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn device_chain(&self, id: u16) -> alloc::vec::Vec<(u64, u32, bool)> {
        match &self.ring {
            Ring::Split(ring) => ring.device_chain(id),
            Ring::Packed(_) => {
                panic!(
                    "device_chain drives the split ring; packed tests read their own descriptors"
                )
            }
        }
    }
}

/// Translates a driver's buffers into device addresses.
fn build_chain<T: VirtioTransport>(
    transport: &T,
    inputs: &[&[u8]],
    outputs: &mut [&mut [u8]],
    chain: &mut [ChainEntry; MAX_CHAIN_BUFFERS],
) -> Result<usize, VirtqueueError> {
    let buffers = inputs.len() + outputs.len();
    if buffers == 0 {
        return Err(VirtqueueError::EmptyChain);
    }
    if buffers > MAX_CHAIN_BUFFERS {
        return Err(VirtqueueError::ChainTooLong {
            actual: buffers,
            limit: MAX_CHAIN_BUFFERS,
        });
    }

    let dma = transport.bus().dma();
    let mut used = 0;
    for input in inputs {
        #[cfg(test)]
        crate::testing::register_transient_dma(input.as_ptr().cast_mut(), input.len(), false);
        chain[used] = entry(dma, input, false)?;
        used += 1;
    }
    for output in outputs.iter_mut() {
        #[cfg(test)]
        crate::testing::register_transient_dma(output.as_mut_ptr(), output.len(), true);
        chain[used] = entry(dma, output, true)?;
        used += 1;
    }
    Ok(used)
}

/// One descriptor over a pre-translated device address whose backing is
/// owned by the request or driver until the chain completes.
fn device_entry(
    address: DeviceAddress,
    len: usize,
    writable: bool,
) -> Result<ChainEntry, VirtqueueError> {
    if len == 0 {
        return Err(VirtqueueError::EmptyChain);
    }
    let len = u32::try_from(len).map_err(|_| VirtqueueError::ChainTooLong {
        actual: len,
        limit: u32::MAX as usize,
    })?;
    Ok(ChainEntry {
        addr: address.get(),
        len,
        writable,
    })
}

fn entry<P: DmaMemory>(
    dma: &P,
    buffer: &[u8],
    writable: bool,
) -> Result<ChainEntry, VirtqueueError> {
    if buffer.is_empty() {
        return Err(VirtqueueError::EmptyChain);
    }
    Ok(ChainEntry {
        addr: dma
            .device_range(buffer)
            .map_err(|error| match error {
                DmaError::Unreachable { address, bytes } => {
                    VirtqueueError::Unreachable { address, bytes }
                }
                other => VirtqueueError::Memory(other),
            })?
            .get(),
        len: u32::try_from(buffer.len()).map_err(|_| VirtqueueError::ChainTooLong {
            actual: buffer.len(),
            limit: u32::MAX as usize,
        })?,
        writable,
    })
}

/// Casts a DMA ring byte pointer `ptr` to `*mut T` after asserting natural
/// alignment for `T`.
#[inline]
pub(crate) fn cast_aligned_mut<T>(ptr: *mut u8) -> *mut T {
    let align = core::mem::align_of::<T>();
    assert!(
        ptr.addr().is_multiple_of(align),
        "virtqueue DMA pointer {:#x} is not {align}-byte aligned",
        ptr.addr()
    );
    ptr.cast::<T>()
}

/// `vring_need_event` (virtio 1.2 §2.7.6.1): kick only when the device's
/// advertised event index falls inside the window of entries published
/// since the previous notification decision.
fn need_event(event: u16, new: u16, old: u16) -> bool {
    new.wrapping_sub(event).wrapping_sub(1) < new.wrapping_sub(old)
}
