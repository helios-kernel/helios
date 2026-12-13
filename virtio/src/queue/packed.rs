//! The packed virtqueue layout of virtio 1.1 (§2.8).
//!
//! One descriptor ring carries both directions: the driver marks a
//! descriptor available by writing its AVAIL/USED flag pair to its own
//! wrap counter, and the device marks it used by writing both bits to
//! the device wrap counter. Chains are identified by a driver-chosen
//! buffer id rather than by a descriptor index, so a chain of `n`
//! buffers costs `n` ring positions but only one identifier — or one
//! ring position when it goes through an indirect table.

use core::alloc::Layout;
use core::sync::atomic::{AtomicU16, Ordering, fence};

use alloc::boxed::Box;

use helios_hal::dma::{DmaBuffer, DmaMemory};

use crate::bus::DeviceBus;
use crate::features::NegotiatedFeatures;
use crate::transport::VirtioTransport;

use super::{
    ChainEntry, DESCRIPTOR_BYTES, READ_WRITE, RingCore, RingOps, TransportBuffer, VirtqueueError,
    cast_aligned_mut, need_event,
};

const DESC_F_NEXT: u16 = 1;
const DESC_F_WRITE: u16 = 2;
const DESC_F_INDIRECT: u16 = 1 << 2;
const DESC_F_AVAIL: u16 = 1 << 7;
const DESC_F_USED: u16 = 1 << 15;

const EVENT_FLAG_ENABLE: u16 = 0;
const EVENT_FLAG_DISABLE: u16 = 1;
const EVENT_FLAG_DESC: u16 = 2;
const EVENT_WRAP_SHIFT: u16 = 15;
const EVENT_OFFSET_MASK: u16 = (1 << EVENT_WRAP_SHIFT) - 1;

/// Both event suppression structures are `{ le16 off_wrap, le16 flags }`.
const EVENT_SUPPRESS_BYTES: usize = 4;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct PackedDescriptor {
    pub(super) addr: u64,
    pub(super) len: u32,
    pub(super) id: u16,
    pub(super) flags: u16,
}

pub(super) struct PackedRing<T: VirtioTransport> {
    core: RingCore<TransportBuffer<T>>,
    descriptors: TransportBuffer<T>,
    driver_event: TransportBuffer<T>,
    device_event: TransportBuffer<T>,
    /// Ring positions each in-flight chain occupies, indexed by buffer
    /// id. Zero means the identifier is not in flight.
    slots: Box<[u16]>,
    next_avail: u16,
    avail_wrap: bool,
    next_used: u16,
    used_wrap: bool,
    free_slots: u16,
    /// When set, completions consumed from the ring do not republish the
    /// driver event suppression structure (NAPI-style suppression while the
    /// owning processor is running or idle-polling).
    interrupts_suppressed: bool,
}

impl<T: VirtioTransport> RingOps<T> for PackedRing<T> {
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
        let event_layout = Layout::from_size_align(EVENT_SUPPRESS_BYTES, 4)
            .map_err(|_| VirtqueueError::RingAllocation)?;

        let ring = Self {
            core: RingCore::new(dma, size, chain_limit, features)?,
            descriptors: dma
                .allocate_resident(descriptor_layout, READ_WRITE)
                .map_err(|_| VirtqueueError::RingAllocation)?,
            driver_event: dma
                .allocate_resident(event_layout, READ_WRITE)
                .map_err(|_| VirtqueueError::RingAllocation)?,
            device_event: dma
                .allocate_resident(event_layout, READ_WRITE)
                .map_err(|_| VirtqueueError::RingAllocation)?,
            slots: alloc::vec![0_u16; usize::from(size)].into_boxed_slice(),
            next_avail: 0,
            avail_wrap: true,
            next_used: 0,
            used_wrap: true,
            free_slots: size,
            interrupts_suppressed: false,
        };
        ring.publish_used_event();
        ring.program(transport, index);
        Ok(ring)
    }

    /// Writes one chain into the ring.
    ///
    /// The packed layout has no aggregate available index: a chain
    /// becomes visible the moment its head descriptor's flags are
    /// written, which happens here behind a release fence. `publish`
    /// therefore only matters to the split layout; batching in this
    /// layout is expressed by deferring the kick, not the visibility.
    fn submit(&mut self, chain: &[ChainEntry], _publish: bool) -> Result<u16, VirtqueueError> {
        self.core.check_chain(chain)?;
        let indirect = self.core.use_indirect(chain.len());
        let needed = self.core.descriptors_needed(chain.len());
        if usize::from(self.free_slots) < needed || self.core.ids.available() == 0 {
            return Err(VirtqueueError::Full { needed });
        }

        let id = self
            .core
            .ids
            .allocate()
            .expect("identifier capacity was checked");
        let head_position = self.next_avail;
        let mut position = self.next_avail;
        let mut wrap = self.avail_wrap;

        let head_flags = if indirect {
            let tables = self
                .core
                .indirect
                .as_ref()
                .expect("indirect submission without indirect tables");
            assert!(
                chain.len() <= tables.entries(),
                "indirect chain exceeds the table capacity"
            );
            let table = cast_aligned_mut::<PackedDescriptor>(tables.table_ptr(id));
            for (slot, entry) in chain.iter().enumerate() {
                // Indirect tables carry no chaining and no identifier:
                // the device reads `len / 16` descriptors in order.
                let descriptor = PackedDescriptor {
                    addr: entry.addr,
                    len: entry.len,
                    id: 0,
                    flags: if entry.writable { DESC_F_WRITE } else { 0 },
                };
                // SAFETY: `slot < chain.len() <= tables.entries()`, so
                // the offset stays inside `id`'s pre-allocated indirect
                // table.
                let dst = unsafe { table.add(slot) };
                // SAFETY: `dst` points to a valid, aligned
                // `PackedDescriptor` slot in `id`'s indirect table, and
                // `id` is freshly allocated so the device cannot read it
                // until the head descriptor is published below.
                unsafe { dst.write_volatile(descriptor) };
            }
            self.write_descriptor_body(
                head_position,
                tables.table_addr(id),
                (chain.len() * DESCRIPTOR_BYTES) as u32,
                id,
            );
            self.advance(&mut position, &mut wrap);
            DESC_F_INDIRECT | availability(self.avail_wrap)
        } else {
            let mut head_flags = 0;
            for (offset, entry) in chain.iter().enumerate() {
                let last = offset + 1 == chain.len();
                let mut flags = availability(wrap);
                if entry.writable {
                    flags |= DESC_F_WRITE;
                }
                if !last {
                    flags |= DESC_F_NEXT;
                }
                self.write_descriptor_body(position, entry.addr, entry.len, id);
                if offset == 0 {
                    head_flags = flags;
                } else {
                    self.write_descriptor_flags(position, flags);
                }
                self.advance(&mut position, &mut wrap);
            }
            head_flags
        };

        // The chain's descriptors and the buffers they name must be
        // visible before the head descriptor hands ownership over.
        fence(Ordering::Release);
        self.write_descriptor_flags(head_position, head_flags);

        self.next_avail = position;
        self.avail_wrap = wrap;
        let occupied = u16::try_from(needed).expect("chain length fits a ring position count");
        self.slots[usize::from(id)] = occupied;
        self.free_slots -= occupied;
        self.core.num_added = self.core.num_added.wrapping_add(occupied);
        self.core.record_chain(id, chain);
        Ok(id)
    }

    fn publish(&mut self) {}

    fn has_pending_used(&self) -> bool {
        is_used(self.read_descriptor_flags(self.next_used), self.used_wrap)
    }

    fn used_ring_view(&self) -> super::UsedRingView {
        let descriptors = cast_aligned_mut::<PackedDescriptor>(self.descriptors.as_ptr());
        super::UsedRingView::packed(descriptors, self.core.size)
    }

    fn used_cursor_bits(&self) -> u32 {
        (u32::from(self.interrupts_suppressed) << 17)
            | (u32::from(self.used_wrap) << 16)
            | u32::from(self.next_used)
    }

    fn suppress_interrupts(&mut self) {
        self.interrupts_suppressed = true;
        self.write_driver_event(0, EVENT_FLAG_DISABLE);
    }

    fn enable_interrupts_and_check_used(&mut self) -> bool {
        self.interrupts_suppressed = false;
        self.publish_used_event();
        // Store-load barrier: the device must observe the re-enabled
        // driver event suppression state before the driver re-tests the
        // ring and parks.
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
        // Store-load barrier: the head descriptor's ownership store must
        // reach the device before its suppression state is read.
        fence(Ordering::SeqCst);
        let (off_wrap, flags) = self.read_device_event();
        if flags != EVENT_FLAG_DESC {
            return flags != EVENT_FLAG_DISABLE;
        }

        let new = self.next_avail;
        let old = new.wrapping_sub(self.core.num_added);
        let event_wrap = off_wrap >> EVENT_WRAP_SHIFT != 0;
        let mut event = off_wrap & EVENT_OFFSET_MASK;
        if event_wrap != self.avail_wrap {
            event = event.wrapping_sub(self.core.size);
        }
        need_event(event, new, old)
    }

    fn notification_data(&self, index: u16) -> u32 {
        let offset =
            (self.next_avail & EVENT_OFFSET_MASK) | ((self.avail_wrap as u16) << EVENT_WRAP_SHIFT);
        u32::from(index) | (u32::from(offset) << 16)
    }

    fn clear_added(&mut self) {
        self.core.num_added = 0;
    }

    fn available(&self) -> usize {
        usize::from(self.free_slots.min(self.core.ids.available()))
    }

    fn has_room_for(&self, buffers: usize) -> bool {
        usize::from(self.free_slots) >= self.core.descriptors_needed(buffers)
            && self.core.ids.available() != 0
    }

    fn next_id(&self) -> u16 {
        self.core.ids.peek()
    }

    fn in_flight_chains(&self) -> usize {
        self.core.in_flight.count()
    }

    fn reprogram(&mut self, transport: &T, index: u16) {
        zero(&self.descriptors);
        zero(&self.driver_event);
        zero(&self.device_event);
        self.slots.fill(0);
        self.next_avail = 0;
        self.avail_wrap = true;
        self.next_used = 0;
        self.used_wrap = true;
        self.free_slots = self.core.size;
        self.interrupts_suppressed = false;
        self.core.clear();
        self.publish_used_event();
        self.program(transport, index);
    }
}

impl<T: VirtioTransport> PackedRing<T> {
    fn program(&self, transport: &T, index: u16) {
        transport.set_queue(
            index,
            self.core.size,
            self.descriptors.device_address().get(),
            self.driver_event.device_address().get(),
            self.device_event.device_address().get(),
        );
    }

    fn advance(&self, position: &mut u16, wrap: &mut bool) {
        *position += 1;
        if *position >= self.core.size {
            *position = 0;
            *wrap = !*wrap;
        }
    }

    /// Reads the next used descriptor per virtio 1.2 §2.8.10: inspect
    /// `flags` first, issue an acquire fence, and only then read `id` and
    /// `len`.
    fn try_read_used(&self, position: u16) -> Option<(u16, u32)> {
        read_used_entry(
            || self.read_descriptor_flags(position),
            || fence(Ordering::Acquire),
            || self.read_descriptor_used(position),
            self.used_wrap,
        )
    }

    fn pop_used_unordered(&mut self) -> Result<Option<(u16, u32)>, VirtqueueError> {
        let Some((id, len)) = self.try_read_used(self.next_used) else {
            return Ok(None);
        };
        let id = self.core.complete_head(u32::from(id))?;
        self.finish_completion(id);
        Ok(Some((id, len)))
    }

    /// VIRTIO_F_IN_ORDER completion (virtio 1.2 §2.8.9).
    ///
    /// The device may collapse a batch of chains into a single used
    /// descriptor, written at the position of the batch's first
    /// descriptor and naming the batch's last buffer id. Whether it did
    /// is unambiguous here: every used descriptor carries the device's
    /// wrap counter, so the driver knows exactly one entry was written
    /// and expands it back into the chains it submitted before that id.
    fn pop_used_in_order(&mut self) -> Result<Option<(u16, u32)>, VirtqueueError> {
        if self.core.batch.remaining == 0 {
            let Some((id, len)) = self.try_read_used(self.next_used) else {
                return Ok(None);
            };
            let in_flight = self.core.in_flight.count();
            self.core
                .begin_in_order_batch(u32::from(id), len, in_flight)?;
        }

        let (id, len) = self.core.next_in_order_completion();
        let id = self.core.complete_head(u32::from(id))?;
        self.finish_completion(id);
        Ok(Some((id, len)))
    }

    /// `id` has already been taken out of the in-flight set, so it is a
    /// chain this driver submitted and `slots` holds its ring positions.
    fn finish_completion(&mut self, id: u16) {
        let occupied = self.slots[usize::from(id)];
        debug_assert!(
            occupied != 0,
            "in-flight buffer id {id} occupies no ring position"
        );
        self.slots[usize::from(id)] = 0;
        self.free_slots += occupied;
        let mut position = self.next_used;
        let mut wrap = self.used_wrap;
        for _ in 0..occupied {
            self.advance(&mut position, &mut wrap);
        }
        self.next_used = position;
        self.used_wrap = wrap;
        self.core.ids.release(id);
        if self.core.features.event_idx() && !self.interrupts_suppressed {
            self.publish_used_event();
            // Store-load barrier: the device must see how far the driver
            // has consumed before the driver decides the ring is empty
            // and parks.
            fence(Ordering::SeqCst);
        }
    }

    /// Publishes the driver's used-buffer suppression state.
    fn publish_used_event(&self) {
        let (off_wrap, flags) = if self.core.features.event_idx() {
            (
                (self.next_used & EVENT_OFFSET_MASK)
                    | ((self.used_wrap as u16) << EVENT_WRAP_SHIFT),
                EVENT_FLAG_DESC,
            )
        } else {
            (0, EVENT_FLAG_ENABLE)
        };
        self.write_driver_event(off_wrap, flags);
    }

    fn write_driver_event(&self, off_wrap: u16, flags: u16) {
        let base = cast_aligned_mut::<u16>(self.driver_event.as_ptr());
        // SAFETY: `driver_event` is a resident 4-byte, 4-byte-aligned
        // DMA buffer owned by `self`, so offset 0 is a valid, aligned
        // `u16` field written only by the driver.
        unsafe { base.write_volatile(off_wrap) };
        // Ensure `off_wrap` is visible before `flags` selects `EVENT_FLAG_DESC`.
        fence(Ordering::Release);
        // SAFETY: `driver_event` holds two `u16` fields (4 bytes), so
        // `base.add(1)` stays within the allocation.
        let flags_ptr = unsafe { base.add(1) };
        // SAFETY: `flags_ptr` is valid and 2-byte-aligned inside
        // `driver_event` and written only by the driver.
        unsafe { flags_ptr.write_volatile(flags) };
    }

    fn read_device_event(&self) -> (u16, u16) {
        let base = cast_aligned_mut::<u16>(self.device_event.as_ptr());
        // SAFETY: `device_event` is a resident 4-byte, 4-byte-aligned
        // DMA buffer owned by `self`, so offset 0 is a valid, aligned
        // `u16` field.
        let off_wrap = unsafe { base.read_volatile() };
        // SAFETY: `device_event` holds two `u16` fields (4 bytes), so
        // `base.add(1)` stays within the allocation.
        let flags_ptr = unsafe { base.add(1) };
        // SAFETY: `flags_ptr` is valid and 2-byte-aligned inside
        // `device_event`.
        let flags = unsafe { flags_ptr.read_volatile() };
        (off_wrap, flags)
    }

    fn descriptor_ptr(&self, position: u16) -> *mut PackedDescriptor {
        assert!(
            position < self.core.size,
            "virtqueue ring position {position} is outside the ring"
        );
        let base = cast_aligned_mut::<PackedDescriptor>(self.descriptors.as_ptr());
        // SAFETY: `position < self.core.size` was just checked, and
        // `self.descriptors` holds `self.core.size` `PackedDescriptor`s.
        unsafe { base.add(usize::from(position)) }
    }

    fn read_descriptor_flags(&self, position: u16) -> u16 {
        let ptr = self.descriptor_ptr(position);
        // SAFETY: `descriptor_ptr` verified `position < self.core.size`, so
        // `ptr` points to a valid `PackedDescriptor` inside `self.descriptors`.
        let flags_ptr = unsafe { core::ptr::addr_of_mut!((*ptr).flags) };
        // SAFETY: `flags_ptr` is 2-byte aligned and inside the resident
        // descriptor ring for the lifetime of `self`.
        unsafe { AtomicU16::from_ptr(flags_ptr) }.load(Ordering::Relaxed)
    }

    /// Reads the `id` and `len` fields of a used descriptor after the
    /// caller has observed the used flags and executed an acquire fence.
    fn read_descriptor_used(&self, position: u16) -> (u16, u32) {
        let ptr = self.descriptor_ptr(position);
        // SAFETY: `descriptor_ptr` verified `position < self.core.size`, so
        // `ptr` points to a valid `PackedDescriptor` inside `self.descriptors`.
        let id_ptr = unsafe { core::ptr::addr_of!((*ptr).id) };
        // SAFETY: `id_ptr` is 2-byte aligned and inside the resident ring.
        let id = unsafe { id_ptr.read_volatile() };
        // SAFETY: as above; `len` is at offset 8 inside `PackedDescriptor`.
        let len_ptr = unsafe { core::ptr::addr_of!((*ptr).len) };
        // SAFETY: `len_ptr` is 4-byte aligned and inside the resident ring.
        let len = unsafe { len_ptr.read_volatile() };
        (id, len)
    }

    #[cfg(test)]
    fn read_descriptor(&self, position: u16) -> PackedDescriptor {
        let ptr = self.descriptor_ptr(position);
        // SAFETY: `descriptor_ptr` verified `position < self.core.size`,
        // and `self.descriptors` is resident and aligned for
        // `PackedDescriptor` for the lifetime of `self`.
        unsafe { ptr.read_volatile() }
    }

    /// Writes everything but the ownership flags, which the caller
    /// publishes afterwards.
    fn write_descriptor_body(&self, position: u16, addr: u64, len: u32, id: u16) {
        let ptr = self.descriptor_ptr(position);
        // SAFETY: `descriptor_ptr` checked `position < self.core.size`, so
        // `ptr` points to a valid, 16-byte-aligned `PackedDescriptor` slot.
        let addr_ptr = unsafe { core::ptr::addr_of_mut!((*ptr).addr) };
        // SAFETY: `addr_ptr` is 8-byte aligned inside `ptr`, owned by the
        // writer until the flags field publishes the descriptor.
        unsafe { addr_ptr.write_volatile(addr) };
        // SAFETY: as above; `len` lies inside the 16-byte `PackedDescriptor`.
        let len_ptr = unsafe { core::ptr::addr_of_mut!((*ptr).len) };
        // SAFETY: `len_ptr` is 4-byte aligned inside `ptr`.
        unsafe { len_ptr.write_volatile(len) };
        // SAFETY: as above; `id` lies inside the 16-byte `PackedDescriptor`.
        let id_ptr = unsafe { core::ptr::addr_of_mut!((*ptr).id) };
        // SAFETY: `id_ptr` is 2-byte aligned inside `ptr`.
        unsafe { id_ptr.write_volatile(id) };
    }

    fn write_descriptor_flags(&self, position: u16, flags: u16) {
        let ptr = self.descriptor_ptr(position);
        // SAFETY: `descriptor_ptr` checked `position < self.core.size`, so
        // `flags` lies inside the 16-byte `PackedDescriptor` at `position`.
        let flags_ptr = unsafe { core::ptr::addr_of_mut!((*ptr).flags) };
        // SAFETY: `flags_ptr` is 2-byte aligned inside the resident descriptor ring.
        unsafe { AtomicU16::from_ptr(flags_ptr) }.store(flags, Ordering::Relaxed);
    }
}

/// The AVAIL/USED pair a driver writes for the given wrap counter.
fn availability(wrap: bool) -> u16 {
    if wrap { DESC_F_AVAIL } else { DESC_F_USED }
}

pub(super) fn is_used(flags: u16, used_wrap: bool) -> bool {
    let avail = flags & DESC_F_AVAIL != 0;
    let used = flags & DESC_F_USED != 0;
    avail == used && used == used_wrap
}

/// Executes the packed virtqueue used-descriptor read sequence
/// (virtio 1.2 §2.8.10): read flags, check the wrap bits, execute the
/// acquire barrier, and only then read `id` and `len`.
pub(super) fn read_used_entry(
    read_flags: impl FnOnce() -> u16,
    acquire: impl FnOnce(),
    read_id_len: impl FnOnce() -> (u16, u32),
    used_wrap: bool,
) -> Option<(u16, u32)> {
    let flags = read_flags();
    if !is_used(flags, used_wrap) {
        return None;
    }
    acquire();
    Some(read_id_len())
}

fn zero<B: DmaBuffer>(buffer: &B) {
    // SAFETY: `buffer` is a resident DMA allocation of `buffer.len()`
    // bytes, and `zero` is only called during `reprogram` under `&mut
    // self` after the device queue has been reset.
    unsafe {
        buffer.as_ptr().write_bytes(0, buffer.len());
    }
}

#[cfg(test)]
impl<T: VirtioTransport> PackedRing<T> {
    pub(super) fn descriptor(&self, position: u16) -> PackedDescriptor {
        self.read_descriptor(position)
    }

    /// Test helper: raw pointer to descriptor `position` for concurrent
    /// device-side completion tests without aliasing `&PackedRing` against
    /// `&mut VirtQueue`.
    pub(super) fn raw_descriptor_ptr(&self, position: u16) -> *mut PackedDescriptor {
        self.descriptor_ptr(position)
    }

    /// Test helper: writes raw flags directly into descriptor `position` to
    /// simulate unexpected wrap/avail/used flag patterns from an untrusted device.
    pub(super) fn device_set_flags(&self, position: u16, flags: u16) {
        self.write_descriptor_flags(position, flags);
    }

    pub(super) fn indirect_descriptor(&self, id: u16, slot: usize) -> PackedDescriptor {
        let tables = self
            .core
            .indirect
            .as_ref()
            .expect("queue has no indirect tables");
        let base = cast_aligned_mut::<PackedDescriptor>(tables.table_ptr(id));
        // SAFETY: `table_ptr` checked `id` is in range, and test callers
        // index `slot < tables.entries()` inside `id`'s indirect table.
        let ptr = unsafe { base.add(slot) };
        // SAFETY: `ptr` points to a valid, aligned `PackedDescriptor`
        // inside `id`'s resident indirect table.
        unsafe { ptr.read_volatile() }
    }

    /// The used-buffer suppression state the driver published.
    pub(super) fn driver_event(&self) -> (u16, u16) {
        let base = cast_aligned_mut::<u16>(self.driver_event.as_ptr());
        // SAFETY: `driver_event` is a resident 4-byte, 4-byte-aligned
        // DMA buffer owned by `self`, so offset 0 is a valid, aligned
        // `u16` field.
        let off_wrap = unsafe { base.read_volatile() };
        // SAFETY: `driver_event` holds two `u16` fields (4 bytes), so
        // `base.add(1)` stays within the allocation.
        let flags_ptr = unsafe { base.add(1) };
        // SAFETY: `flags_ptr` is valid and 2-byte-aligned inside
        // `driver_event`.
        let flags = unsafe { flags_ptr.read_volatile() };
        (off_wrap, flags)
    }

    /// Device side: publish an available-buffer suppression state.
    pub(super) fn device_set_event(&self, off_wrap: u16, flags: u16) {
        let base = cast_aligned_mut::<u16>(self.device_event.as_ptr());
        // SAFETY: `device_event` is a resident 4-byte, 4-byte-aligned
        // DMA buffer owned by `self`, so offset 0 is a valid, aligned
        // `u16` field written only by the test device in single-threaded
        // tests.
        unsafe { base.write_volatile(off_wrap) };
        // SAFETY: `device_event` holds two `u16` fields (4 bytes), so
        // `base.add(1)` stays within the allocation.
        let flags_ptr = unsafe { base.add(1) };
        // SAFETY: `flags_ptr` is valid and 2-byte-aligned inside
        // `device_event`.
        unsafe { flags_ptr.write_volatile(flags) };
    }

    /// Device side: mark the chain `id` used at ring position `position`
    /// with the device wrap counter `wrap`.
    pub(super) fn device_complete(&self, position: u16, wrap: bool, id: u16, len: u32) {
        // SAFETY: `descriptor_ptr(position)` is valid and aligned inside the
        // resident descriptor ring for `self`.
        unsafe { device_complete_raw_ptr(self.descriptor_ptr(position), wrap, id, len) };
    }

    pub(super) fn avail_position(&self) -> (u16, bool) {
        (self.next_avail, self.avail_wrap)
    }
}

/// Test helper: publishes a packed completion through a raw descriptor
/// pointer without needing `&PackedRing`.
///
/// # Safety
///
/// `ptr` must point to a valid, 16-byte-aligned `PackedDescriptor` slot
/// inside a live resident descriptor ring whose `len` and `id` fields are not
/// concurrently written by another thread.
#[cfg(test)]
pub(super) unsafe fn device_complete_raw_ptr(
    ptr: *mut PackedDescriptor,
    wrap: bool,
    id: u16,
    len: u32,
) {
    // SAFETY: caller guarantees `ptr` points to a valid `PackedDescriptor`.
    let len_ptr = unsafe { core::ptr::addr_of_mut!((*ptr).len) };
    // SAFETY: `len_ptr` is 4-byte aligned and not concurrently read until
    // `flags` is published below.
    unsafe { len_ptr.write_volatile(len) };
    // SAFETY: caller guarantees `ptr` points to a valid `PackedDescriptor`.
    let id_ptr = unsafe { core::ptr::addr_of_mut!((*ptr).id) };
    // SAFETY: `id_ptr` is 2-byte aligned and not concurrently read until
    // `flags` is published below.
    unsafe { id_ptr.write_volatile(id) };
    fence(Ordering::Release);
    let flags = if wrap { DESC_F_AVAIL | DESC_F_USED } else { 0 };
    // SAFETY: caller guarantees `ptr` points to a valid `PackedDescriptor`.
    let flags_ptr = unsafe { core::ptr::addr_of_mut!((*ptr).flags) };
    // SAFETY: `flags_ptr` is 2-byte aligned inside the resident ring.
    unsafe { AtomicU16::from_ptr(flags_ptr) }.store(flags, Ordering::Relaxed);
}
