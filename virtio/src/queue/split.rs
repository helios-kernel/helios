//! The split virtqueue layout of virtio 1.0 (§2.7).
//!
//! Three device-visible areas: a descriptor table, a driver-owned
//! available ring, and a device-owned used ring. Descriptor identifiers
//! are indices into the table, so a chain of `n` buffers costs `n`
//! identifiers unless it is pushed into an indirect table, which costs
//! one.

use core::alloc::Layout;
use core::mem::size_of;
use core::sync::atomic::{AtomicU16, Ordering, fence};

use alloc::boxed::Box;

use helios_hal::dma::{DmaBuffer, DmaMemory};

use crate::bus::DeviceBus;
use crate::features::NegotiatedFeatures;
use crate::transport::VirtioTransport;

use super::{
    ChainEntry, DESCRIPTOR_BYTES, MAX_CHAIN_BUFFERS, READ_WRITE, RingCore, RingOps,
    TransportBuffer, VirtqueueError, cast_aligned_mut, need_event,
};

const DESC_FLAG_NEXT: u16 = 1;
const DESC_FLAG_WRITE: u16 = 2;
const DESC_FLAG_INDIRECT: u16 = 4;
const AVAIL_FLAG_NO_INTERRUPT: u16 = 1;
const USED_FLAG_NO_NOTIFY: u16 = 1;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Descriptor {
    pub(super) addr: u64,
    pub(super) len: u32,
    pub(super) flags: u16,
    pub(super) next: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct UsedElem {
    pub(super) id: u32,
    pub(super) len: u32,
}

pub(super) struct SplitRing<T: VirtioTransport> {
    core: RingCore<TransportBuffer<T>>,
    descriptors: TransportBuffer<T>,
    driver_area: TransportBuffer<T>,
    device_area: TransportBuffer<T>,
    desc_shadow: Box<[Descriptor]>,
    /// Next available-ring slot the driver will fill. Free running, so
    /// it doubles as the value published in the available index.
    avail_idx: u16,
    last_used_idx: u16,
    /// When set, completions consumed from the used ring do not
    /// republish `used_event` (NAPI-style suppression while the owning
    /// processor is running or idle-polling).
    interrupts_suppressed: bool,
}

impl<T: VirtioTransport> RingOps<T> for SplitRing<T> {
    fn new(
        transport: &T,
        index: u16,
        size: u16,
        chain_limit: u16,
        features: NegotiatedFeatures,
    ) -> Result<Self, VirtqueueError> {
        let dma = transport.bus().dma();
        let descriptor_layout =
            Layout::from_size_align(DESCRIPTOR_BYTES * usize::from(size), DESCRIPTOR_BYTES)
                .map_err(|_| VirtqueueError::RingAllocation)?;
        let driver_layout = Layout::from_size_align(driver_area_len(size), 2)
            .map_err(|_| VirtqueueError::RingAllocation)?;
        let device_layout = Layout::from_size_align(device_area_len(size), 4)
            .map_err(|_| VirtqueueError::RingAllocation)?;

        let ring = Self {
            core: RingCore::new(dma, size, chain_limit, features)?,
            descriptors: dma
                .allocate_resident(descriptor_layout, READ_WRITE)
                .map_err(|_| VirtqueueError::RingAllocation)?,
            driver_area: dma
                .allocate_resident(driver_layout, READ_WRITE)
                .map_err(|_| VirtqueueError::RingAllocation)?,
            device_area: dma
                .allocate_resident(device_layout, READ_WRITE)
                .map_err(|_| VirtqueueError::RingAllocation)?,
            desc_shadow: alloc::vec![Descriptor::default(); usize::from(size)].into_boxed_slice(),
            avail_idx: 0,
            last_used_idx: 0,
            interrupts_suppressed: false,
        };
        ring.program(transport, index);
        Ok(ring)
    }

    fn submit(&mut self, chain: &[ChainEntry], publish: bool) -> Result<u16, VirtqueueError> {
        self.core.check_chain(chain)?;
        let indirect = self.core.use_indirect(chain.len());
        let needed = self.core.descriptors_needed(chain.len());
        if usize::from(self.core.ids.available()) < needed {
            return Err(VirtqueueError::Full { needed });
        }

        let head = if indirect {
            self.write_indirect_chain(chain)
        } else {
            self.write_linked_chain(chain)
        };

        self.core.record_chain(head, chain);
        let slot = self.avail_idx & (self.core.size - 1);
        self.write_avail_ring(slot, head);
        self.avail_idx = self.avail_idx.wrapping_add(1);
        self.core.num_added = self.core.num_added.wrapping_add(1);
        if publish {
            self.publish();
        }
        Ok(head)
    }

    fn publish(&mut self) {
        // The available ring entries and the buffers they name must be
        // visible before the index that exposes them.
        fence(Ordering::Release);
        self.write_avail_idx(self.avail_idx);
    }

    fn has_pending_used(&self) -> bool {
        self.read_used_idx() != self.last_used_idx
    }

    fn used_ring_view(&self) -> super::UsedRingView {
        let base = cast_aligned_mut::<u16>(self.device_area.as_ptr());
        // SAFETY: `device_area` is `4 + size * size_of::<UsedElem>() + 2`
        // bytes and 4-byte aligned, so `u16` offset 1 (`used.idx`) is 2-byte
        // aligned and inside the resident allocation for the ring's lifetime.
        let used_idx = unsafe { base.add(1) };
        super::UsedRingView::split(used_idx)
    }

    fn used_cursor_bits(&self) -> u32 {
        (u32::from(self.interrupts_suppressed) << 16) | u32::from(self.last_used_idx)
    }

    fn suppress_interrupts(&mut self) {
        self.interrupts_suppressed = true;
        if self.core.features.event_idx() {
            // Place `used_event` behind `last_used_idx` so the next used
            // completion does not satisfy `need_event(used_event, new, old)`.
            self.write_used_event(self.last_used_idx.wrapping_sub(1));
        } else {
            self.write_avail_flags(AVAIL_FLAG_NO_INTERRUPT);
        }
    }

    fn enable_interrupts_and_check_used(&mut self) -> bool {
        self.interrupts_suppressed = false;
        if self.core.features.event_idx() {
            self.write_used_event(self.last_used_idx);
        } else {
            self.write_avail_flags(0);
        }
        // Store-load barrier (virtio 1.2 §2.7.7.2 / Linux
        // `virtqueue_enable_cb_prepare` + `virtqueue_poll`): the updated
        // suppression state must reach the device before the driver
        // re-tests `used.idx` and parks.
        fence(Ordering::SeqCst);
        self.has_pending_used()
    }

    fn interrupts_suppressed(&self) -> bool {
        self.interrupts_suppressed
    }

    fn pop_used(&mut self) -> Result<Option<(u16, u32)>, VirtqueueError> {
        if self.core.features.in_order() {
            self.pop_used_in_order()
        } else {
            self.pop_used_unordered()
        }
    }

    fn should_notify(&self) -> bool {
        // Store-load barrier (virtio 1.2 §2.7.10, Linux's
        // virtqueue_kick_prepare): the available index store must be
        // visible to the device before its suppression state is read, or
        // a device that just re-enabled notifications can miss the entry
        // while the driver reads a stale avail_event and suppresses the
        // kick, stalling the queue until the next submission.
        fence(Ordering::SeqCst);
        if self.core.features.event_idx() {
            let new = self.avail_idx;
            let old = new.wrapping_sub(self.core.num_added);
            return need_event(self.read_avail_event(), new, old);
        }
        self.read_used_flags() & USED_FLAG_NO_NOTIFY == 0
    }

    fn notification_data(&self, index: u16) -> u32 {
        u32::from(index) | (u32::from(self.avail_idx) << 16)
    }

    fn clear_added(&mut self) {
        self.core.num_added = 0;
    }

    fn available(&self) -> usize {
        usize::from(self.core.ids.available())
    }

    fn has_room_for(&self, buffers: usize) -> bool {
        usize::from(self.core.ids.available()) >= self.core.descriptors_needed(buffers)
    }

    fn next_id(&self) -> u16 {
        self.core.ids.peek()
    }

    fn in_flight_chains(&self) -> usize {
        self.core.in_flight.count()
    }

    fn reprogram(&mut self, transport: &T, index: u16) {
        zero(&self.descriptors);
        zero(&self.driver_area);
        zero(&self.device_area);
        self.desc_shadow.fill(Descriptor::default());
        self.avail_idx = 0;
        self.last_used_idx = 0;
        self.interrupts_suppressed = false;
        self.core.clear();
        self.program(transport, index);
    }
}

impl<T: VirtioTransport> SplitRing<T> {
    fn program(&self, transport: &T, index: u16) {
        transport.set_queue(
            index,
            self.core.size,
            self.descriptors.device_address().get(),
            self.driver_area.device_address().get(),
            self.device_area.device_address().get(),
        );
    }

    /// Writes a chain into the head's pre-allocated indirect table and
    /// returns the single ring descriptor that points at it.
    fn write_indirect_chain(&mut self, chain: &[ChainEntry]) -> u16 {
        let head = self
            .core
            .ids
            .allocate()
            .expect("indirect chain capacity was checked");
        let tables = self
            .core
            .indirect
            .as_ref()
            .expect("indirect submission without indirect tables");
        assert!(
            chain.len() <= tables.entries(),
            "indirect chain exceeds the table capacity"
        );
        let table = cast_aligned_mut::<Descriptor>(tables.table_ptr(head));
        for (position, entry) in chain.iter().enumerate() {
            let last = position + 1 == chain.len();
            let descriptor = Descriptor {
                addr: entry.addr,
                len: entry.len,
                flags: entry_flags(entry.writable, !last),
                next: if last { 0 } else { (position + 1) as u16 },
            };
            // SAFETY: `position < chain.len() <= tables.entries()`, so
            // the offset stays inside `head`'s pre-allocated indirect
            // table.
            let dst = unsafe { table.add(position) };
            // SAFETY: `dst` points to a valid, aligned `Descriptor`
            // slot in `head`'s indirect table, and `head` is freshly
            // allocated so the device cannot read it until `publish`
            // advances `avail_idx`.
            unsafe { dst.write_volatile(descriptor) };
        }

        let descriptor = Descriptor {
            addr: tables.table_addr(head),
            len: (chain.len() * DESCRIPTOR_BYTES) as u32,
            flags: DESC_FLAG_INDIRECT,
            next: 0,
        };
        self.desc_shadow[usize::from(head)] = descriptor;
        self.write_desc(head);
        head
    }

    /// Writes a chain as linked entries of the main descriptor table.
    fn write_linked_chain(&mut self, chain: &[ChainEntry]) -> u16 {
        let mut ids = [0_u16; MAX_CHAIN_BUFFERS];
        for slot in ids.iter_mut().take(chain.len()) {
            *slot = self
                .core
                .ids
                .allocate()
                .expect("chain capacity was checked before allocating");
        }

        for (position, entry) in chain.iter().enumerate() {
            let last = position + 1 == chain.len();
            let id = ids[position];
            self.desc_shadow[usize::from(id)] = Descriptor {
                addr: entry.addr,
                len: entry.len,
                flags: entry_flags(entry.writable, !last),
                next: if last { 0 } else { ids[position + 1] },
            };
            self.write_desc(id);
        }
        ids[0]
    }

    fn pop_used_unordered(&mut self) -> Result<Option<(u16, u32)>, VirtqueueError> {
        let used_idx = self.read_used_idx();
        let pending = usize::from(used_idx.wrapping_sub(self.last_used_idx));
        if pending == 0 {
            return Ok(None);
        }
        if pending > self.core.in_flight.count() {
            return Err(VirtqueueError::SpuriousCompletion);
        }
        fence(Ordering::Acquire);
        let elem = self.read_used_elem(self.last_used_idx & (self.core.size - 1));
        let head = self.core.complete_head(elem.id)?;
        self.finish_completion(head);
        Ok(Some((head, elem.len)))
    }

    /// VIRTIO_F_IN_ORDER completion (virtio 1.2 §2.7.9).
    ///
    /// A device that batches chains writes a single used entry at its
    /// current position (`last_used_idx`), naming the batch's last chain,
    /// and advances `used.idx` by the number of chains in the batch,
    /// leaving the skipped ring slots untouched. The driver reads the
    /// entry at `last_used_idx` and expands it across every in-flight
    /// chain up to and including that identifier.
    fn pop_used_in_order(&mut self) -> Result<Option<(u16, u32)>, VirtqueueError> {
        if self.core.batch.remaining == 0 {
            let used_idx = self.read_used_idx();
            let pending = usize::from(used_idx.wrapping_sub(self.last_used_idx));
            if pending == 0 {
                return Ok(None);
            }
            if pending > self.core.in_flight.count() {
                return Err(VirtqueueError::SpuriousCompletion);
            }
            fence(Ordering::Acquire);
            if self.core.order.front().is_none() {
                return Err(VirtqueueError::SpuriousCompletion);
            }
            let mask = self.core.size - 1;
            let elem = self.read_used_elem(self.last_used_idx & mask);
            self.core.begin_in_order_batch(elem.id, elem.len, pending)?;
        }

        let (id, len) = self.core.next_in_order_completion();
        let id = self.core.complete_head(u32::from(id))?;
        self.finish_completion(id);
        Ok(Some((id, len)))
    }

    /// Advances the used cursor, republishes the used event and returns
    /// the chain's descriptors to the pool.
    ///
    /// `head` has already been taken out of the in-flight set, so it is a
    /// chain this driver submitted and the shadow table is its own.
    fn finish_completion(&mut self, head: u16) {
        self.last_used_idx = self.last_used_idx.wrapping_add(1);
        if self.core.features.event_idx() && !self.interrupts_suppressed {
            self.write_used_event(self.last_used_idx);
            // Store-load barrier (Linux's virtqueue_enable_cb_prepare +
            // virtqueue_poll): used_event must reach the device before
            // the caller's next used index read decides the ring is
            // empty, or the device can publish an entry against the
            // stale used_event, skip the interrupt, and leave the caller
            // asleep.
            fence(Ordering::SeqCst);
        }
        self.release_chain(head);
    }

    fn release_chain(&mut self, head: u16) {
        let mut cursor = head;
        for _ in 0..self.core.chain_limit {
            let descriptor = self.desc_shadow[usize::from(cursor)];
            self.core.ids.release(cursor);
            if descriptor.flags & DESC_FLAG_NEXT == 0 {
                return;
            }
            cursor = descriptor.next;
        }
        panic!("virtqueue shadow descriptor chain exceeded chain_limit");
    }

    fn write_desc(&self, index: u16) {
        let base = cast_aligned_mut::<Descriptor>(self.descriptors.as_ptr());
        // SAFETY: `index` is a valid ring descriptor index
        // (`< self.core.size`, bounded by `self.desc_shadow`), so the
        // offset stays within `self.descriptors`.
        let dst = unsafe { base.add(usize::from(index)) };
        // SAFETY: `dst` points to a valid, 16-byte-aligned
        // `Descriptor` slot owned by the driver until `avail_idx` is
        // published.
        unsafe { dst.write_volatile(self.desc_shadow[usize::from(index)]) };
    }

    fn write_avail_ring(&self, slot: u16, head: u16) {
        let base = cast_aligned_mut::<u16>(self.driver_area.as_ptr());
        // SAFETY: `slot < self.core.size`, and `driver_area` holds
        // `2 + size + 1` `u16` entries (`flags`, `idx`, `ring[size]`,
        // `used_event`), so `2 + slot` stays inside the allocation.
        let dst = unsafe { base.add(2 + usize::from(slot)) };
        // SAFETY: `dst` is valid, 2-byte-aligned, and driver-owned
        // until `avail_idx` is published.
        unsafe { dst.write_volatile(head) };
    }

    fn write_avail_flags(&self, flags: u16) {
        let base = cast_aligned_mut::<u16>(self.driver_area.as_ptr());
        // SAFETY: `driver_area` is at least `4 + size * 2 + 2` bytes,
        // so `u16` offset 0 (`avail.flags`) is valid, 2-byte-aligned,
        // and written only by the driver.
        unsafe { base.write_volatile(flags) };
    }

    fn write_avail_idx(&self, index: u16) {
        let base = cast_aligned_mut::<u16>(self.driver_area.as_ptr());
        // SAFETY: `driver_area` is at least `4 + size * 2 + 2` bytes,
        // so `u16` offset 1 (`avail.idx`) is inside the allocation.
        let dst = unsafe { base.add(1) };
        // SAFETY: `dst` is valid, 2-byte-aligned, and only written by
        // the driver.
        unsafe { AtomicU16::from_ptr(dst) }.store(index, Ordering::Relaxed);
    }

    fn read_used_idx(&self) -> u16 {
        let base = cast_aligned_mut::<u16>(self.device_area.as_ptr());
        // SAFETY: `device_area` is `4 + size * size_of::<UsedElem>() + 2`
        // bytes, so `u16` offset 1 (`used.idx`) is inside the allocation.
        let ptr = unsafe { base.add(1) };
        // SAFETY: `ptr` points to the resident, 2-byte-aligned
        // `used.idx` field in `device_area`.
        unsafe { AtomicU16::from_ptr(ptr) }.load(Ordering::Relaxed)
    }

    fn read_used_flags(&self) -> u16 {
        let ptr = cast_aligned_mut::<u16>(self.device_area.as_ptr());
        // SAFETY: `device_area` is a resident, 4-byte-aligned DMA
        // buffer of at least 6 bytes, so offset 0 (`used.flags`) is
        // valid and aligned for `u16`.
        unsafe { ptr.read_volatile() }
    }

    /// Device-written avail_event: the available index after which the
    /// device wants its next notification.
    fn read_avail_event(&self) -> u16 {
        let base = self.device_area.as_ptr();
        // SAFETY: `device_area` has length
        // `4 + size * size_of::<UsedElem>() + 2`, so this offset is the
        // trailing `u16` (`avail_event`) inside the allocation.
        let ptr = unsafe { base.add(4 + usize::from(self.core.size) * size_of::<UsedElem>()) };
        let ptr = cast_aligned_mut::<u16>(ptr);
        // SAFETY: `ptr` is valid and 2-byte-aligned inside the resident
        // `device_area` buffer.
        unsafe { ptr.read_volatile() }
    }

    /// Publishes how far the driver has consumed the used ring so the
    /// device can suppress interrupts for completions already seen.
    fn write_used_event(&self, index: u16) {
        let base = self.driver_area.as_ptr();
        // SAFETY: `driver_area` has length `4 + size * 2 + 2`, so this
        // offset is the trailing `u16` (`used_event`) inside the
        // allocation.
        let ptr = unsafe { base.add(4 + usize::from(self.core.size) * 2) };
        let ptr = cast_aligned_mut::<u16>(ptr);
        // SAFETY: `ptr` is valid, 2-byte-aligned inside `driver_area`,
        // and written only by the driver.
        unsafe { ptr.write_volatile(index) };
    }

    fn read_used_elem(&self, slot: u16) -> UsedElem {
        let base = self.device_area.as_ptr();
        // SAFETY: `slot < self.core.size`, so
        // `4 + slot * size_of::<UsedElem>()` points to an element inside
        // `device_area`.
        let ptr = unsafe { base.add(4 + (usize::from(slot) * size_of::<UsedElem>())) };
        let ptr = cast_aligned_mut::<UsedElem>(ptr);
        // SAFETY: `ptr` is valid and 4-byte-aligned for `UsedElem`
        // inside the resident `device_area` allocation.
        unsafe { ptr.read_volatile() }
    }
}

fn entry_flags(writable: bool, has_next: bool) -> u16 {
    let mut flags = 0;
    if writable {
        flags |= DESC_FLAG_WRITE;
    }
    if has_next {
        flags |= DESC_FLAG_NEXT;
    }
    flags
}

fn zero<B: DmaBuffer>(buffer: &B) {
    // SAFETY: `buffer` is a resident DMA allocation of `buffer.len()`
    // bytes, and `zero` is only called during `reprogram` under `&mut
    // self` after the device queue has been reset.
    unsafe {
        buffer.as_ptr().write_bytes(0, buffer.len());
    }
}

fn driver_area_len(size: u16) -> usize {
    4 + (usize::from(size) * 2) + 2
}

fn device_area_len(size: u16) -> usize {
    4 + (usize::from(size) * size_of::<UsedElem>()) + 2
}

#[cfg(test)]
impl<T: VirtioTransport> SplitRing<T> {
    /// Descriptor `index` as the device would read it.
    pub(super) fn descriptor(&self, index: u16) -> Descriptor {
        let base = cast_aligned_mut::<Descriptor>(self.descriptors.as_ptr());
        // SAFETY: test callers pass `index < self.core.size`, staying
        // within `self.descriptors`.
        let ptr = unsafe { base.add(usize::from(index)) };
        // SAFETY: `ptr` points to a valid, 16-byte-aligned
        // `Descriptor` inside the resident descriptor table.
        unsafe { ptr.read_volatile() }
    }

    /// Test helper: overwrites DMA descriptor `index` without touching the
    /// driver's private shadow table, simulating a malicious device mutating
    /// descriptor memory (e.g. creating a cycle).
    pub(super) fn device_corrupt_descriptor(&self, index: u16, descriptor: Descriptor) {
        assert!(index < self.core.size, "descriptor index out of range");
        let base = cast_aligned_mut::<Descriptor>(self.descriptors.as_ptr());
        // SAFETY: `index < self.core.size` stays within `self.descriptors`.
        let ptr = unsafe { base.add(usize::from(index)) };
        // SAFETY: `ptr` points to a valid, 16-byte-aligned `Descriptor` slot.
        unsafe { ptr.write_volatile(descriptor) };
    }

    /// Entry `slot` of the indirect table belonging to chain `id`.
    pub(super) fn indirect_descriptor(&self, id: u16, slot: usize) -> Descriptor {
        let tables = self
            .core
            .indirect
            .as_ref()
            .expect("queue has no indirect tables");
        let base = cast_aligned_mut::<Descriptor>(tables.table_ptr(id));
        // SAFETY: `table_ptr` checked `id` is in range, and test callers
        // pass `slot < tables.entries()` inside `id`'s indirect table.
        let ptr = unsafe { base.add(slot) };
        // SAFETY: `ptr` points to a valid, 16-byte-aligned
        // `Descriptor` inside `id`'s resident indirect table.
        unsafe { ptr.read_volatile() }
    }

    /// The available flags the device can currently see.
    pub(super) fn published_avail_flags(&self) -> u16 {
        let base = cast_aligned_mut::<u16>(self.driver_area.as_ptr());
        // SAFETY: `driver_area` holds at least `4 + size * 2 + 2`
        // bytes, so `u16` offset 0 (`avail.flags`) is valid and aligned.
        unsafe { base.read_volatile() }
    }

    /// The available index the device can currently see.
    pub(super) fn published_avail_idx(&self) -> u16 {
        let base = cast_aligned_mut::<u16>(self.driver_area.as_ptr());
        // SAFETY: `driver_area` holds at least `4 + size * 2 + 2`
        // bytes, so `u16` offset 1 (`avail.idx`) is inside the buffer.
        let ptr = unsafe { base.add(1) };
        // SAFETY: `ptr` is valid and 2-byte-aligned inside
        // `driver_area`.
        unsafe { AtomicU16::from_ptr(ptr) }.load(Ordering::Relaxed)
    }

    /// The used event the driver last published.
    pub(super) fn published_used_event(&self) -> u16 {
        let base = self.driver_area.as_ptr();
        // SAFETY: `driver_area` has length `4 + size * 2 + 2`, so this
        // offset is the trailing `u16` (`used_event`) inside the
        // allocation.
        let ptr = unsafe { base.add(4 + usize::from(self.core.size) * 2) };
        let ptr = cast_aligned_mut::<u16>(ptr);
        // SAFETY: `ptr` is valid and 2-byte-aligned inside
        // `driver_area`.
        unsafe { ptr.read_volatile() }
    }

    /// Device side: suppress or allow notifications without event index.
    pub(super) fn device_set_used_flags(&self, flags: u16) {
        let ptr = cast_aligned_mut::<u16>(self.device_area.as_ptr());
        // SAFETY: `device_area` is a resident, 4-byte-aligned DMA
        // buffer of at least 6 bytes, so offset 0 (`used.flags`) is
        // valid and aligned for `u16`.
        unsafe { ptr.write_volatile(flags) };
    }

    /// Device side: publish the available index it wants a kick at.
    pub(super) fn device_set_avail_event(&self, value: u16) {
        let base = self.device_area.as_ptr();
        // SAFETY: `device_area` has length
        // `4 + size * size_of::<UsedElem>() + 2`, so this offset is the
        // trailing `u16` (`avail_event`) inside the allocation.
        let ptr = unsafe { base.add(4 + usize::from(self.core.size) * size_of::<UsedElem>()) };
        let ptr = cast_aligned_mut::<u16>(ptr);
        // SAFETY: `ptr` is valid and 2-byte-aligned inside
        // `device_area`.
        unsafe { ptr.write_volatile(value) };
    }

    /// Device side: the buffers of chain `id`, in chain order, as
    /// address/length/writable triples.
    ///
    /// Driver tests need to read the request a driver wrote and answer it
    /// the way a device would; both start from the chain the driver
    /// published, whether it went into the ring directly or into this
    /// chain's indirect table.
    /// Device side: the heads of the chains the device owns right now,
    /// so a test playing a device that is polled can find the one
    /// request it has to answer.
    #[cfg(test)]
    pub(super) fn device_in_flight_heads(&self) -> alloc::vec::Vec<u16> {
        (0..self.core.size)
            .filter(|id| self.core.in_flight.contains(*id))
            .collect()
    }

    #[cfg(test)]
    pub(super) fn device_chain(&self, id: u16) -> alloc::vec::Vec<(u64, u32, bool)> {
        let head = self.descriptor(id);
        let mut buffers = alloc::vec::Vec::new();
        if head.flags & DESC_FLAG_INDIRECT != 0 {
            let entries = usize::try_from(head.len).expect("indirect table length fits a usize")
                / DESCRIPTOR_BYTES;
            for slot in 0..entries {
                let descriptor = self.indirect_descriptor(id, slot);
                buffers.push((
                    descriptor.addr,
                    descriptor.len,
                    descriptor.flags & DESC_FLAG_WRITE != 0,
                ));
            }
            return buffers;
        }
        let mut descriptor = head;
        loop {
            buffers.push((
                descriptor.addr,
                descriptor.len,
                descriptor.flags & DESC_FLAG_WRITE != 0,
            ));
            if descriptor.flags & DESC_FLAG_NEXT == 0 {
                return buffers;
            }
            descriptor = self.descriptor(descriptor.next);
        }
    }

    /// Device side: complete one chain by its identifier.
    pub(super) fn device_complete(&self, id: u16, len: u32) {
        self.device_complete_raw(u32::from(id), len);
    }

    /// Device side: completes with a raw 32-bit used-element id, which a
    /// misbehaving device may set to anything.
    pub(super) fn device_complete_raw(&self, id: u32, len: u32) {
        let used_idx = self.read_used_idx();
        let slot = used_idx & (self.core.size - 1);
        let base = self.device_area.as_ptr();
        // SAFETY: `slot < self.core.size`, so
        // `4 + slot * size_of::<UsedElem>()` points to an element inside
        // `device_area`.
        let elem_ptr = unsafe { base.add(4 + usize::from(slot) * size_of::<UsedElem>()) };
        let elem_ptr = cast_aligned_mut::<UsedElem>(elem_ptr);
        // SAFETY: `elem_ptr` is valid and 4-byte-aligned for `UsedElem`
        // inside the resident `device_area` allocation.
        unsafe { elem_ptr.write_volatile(UsedElem { id, len }) };
        let idx_base = cast_aligned_mut::<u16>(base);
        // SAFETY: `device_area` is at least 6 bytes, so `u16` offset 1
        // (`used.idx`) is inside the allocation.
        let idx_ptr = unsafe { idx_base.add(1) };
        // SAFETY: `idx_ptr` is valid and 2-byte-aligned inside
        // `device_area`.
        unsafe { AtomicU16::from_ptr(idx_ptr) }.store(used_idx.wrapping_add(1), Ordering::Relaxed);
    }

    /// Device side: report `chains` completions with a single used entry
    /// at the current `used.idx` naming the batch's last chain, then
    /// advance `used.idx` by `chains` (virtio 1.2 §2.7.9).
    pub(super) fn device_complete_batch(&self, final_id: u16, len: u32, chains: u16) {
        assert!(
            chains > 0,
            "an in-order batch must cover at least one chain"
        );
        let used_idx = self.read_used_idx();
        let slot = used_idx & (self.core.size - 1);
        let base = self.device_area.as_ptr();
        // SAFETY: `slot < self.core.size`, so
        // `4 + slot * size_of::<UsedElem>()` points to an element inside
        // `device_area`.
        let elem_ptr = unsafe { base.add(4 + usize::from(slot) * size_of::<UsedElem>()) };
        let elem_ptr = cast_aligned_mut::<UsedElem>(elem_ptr);
        // SAFETY: `elem_ptr` is valid and 4-byte-aligned for `UsedElem`
        // inside the resident `device_area` allocation.
        unsafe {
            elem_ptr.write_volatile(UsedElem {
                id: u32::from(final_id),
                len,
            });
        }
        let idx_base = cast_aligned_mut::<u16>(base);
        // SAFETY: `device_area` is at least 6 bytes, so `u16` offset 1
        // (`used.idx`) is inside the allocation.
        let idx_ptr = unsafe { idx_base.add(1) };
        // SAFETY: `idx_ptr` is valid and 2-byte-aligned inside
        // `device_area`.
        unsafe { AtomicU16::from_ptr(idx_ptr) }
            .store(used_idx.wrapping_add(chains), Ordering::Relaxed);
    }

    /// Test helper: writes a raw used element directly at `slot` without
    /// advancing `used.idx`, used to verify skipped batch slots are not read.
    #[cfg(test)]
    pub(super) fn device_poison_used_slot(&self, slot: u16, id: u32, len: u32) {
        let slot = slot & (self.core.size - 1);
        let base = self.device_area.as_ptr();
        // SAFETY: `slot < self.core.size`, so this offset stays inside `device_area`.
        let elem_ptr = unsafe { base.add(4 + usize::from(slot) * size_of::<UsedElem>()) };
        let elem_ptr = cast_aligned_mut::<UsedElem>(elem_ptr);
        // SAFETY: `elem_ptr` is valid and 4-byte-aligned for `UsedElem`.
        unsafe { elem_ptr.write_volatile(UsedElem { id, len }) };
    }

    /// Test helper: sets `used.idx` directly to simulate a device jumping
    /// `used.idx` past the number of in-flight chains.
    #[cfg(test)]
    pub(super) fn device_set_used_idx(&self, used_idx: u16) {
        let idx_base = cast_aligned_mut::<u16>(self.device_area.as_ptr());
        // SAFETY: `device_area` is at least 6 bytes, so `u16` offset 1
        // (`used.idx`) is inside the allocation.
        let idx_ptr = unsafe { idx_base.add(1) };
        // SAFETY: `idx_ptr` is valid and 2-byte-aligned inside `device_area`.
        unsafe { AtomicU16::from_ptr(idx_ptr) }.store(used_idx, Ordering::Relaxed);
    }

    /// Test helper: seeds both available and used indices to `start` on an
    /// idle ring so Miri can exercise the `u16::MAX -> 0` wrap boundary
    /// without iterating 65,536 rounds.
    #[cfg(all(test, miri))]
    pub(super) fn seed_wrap_indices(&mut self, start: u16) {
        self.avail_idx = start;
        self.last_used_idx = start;
        self.write_avail_idx(start);
        self.device_set_used_idx(start);
    }
}
