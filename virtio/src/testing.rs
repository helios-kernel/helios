//! Recording device fakes shared by the virtio unit tests.
//!
//! Two fakes live here. [`MmioRegisterBus`] is a plain register file used
//! to exercise the MMIO transport's register layout. [`FakeTransport`] is
//! a transport that allocates real host memory for the virtqueue rings
//! and records every driver-visible side effect — queue programming,
//! kicks, notification-data payloads and per-queue resets — so the queue
//! tests can assert on them and can play the device side by writing into
//! the rings directly.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::alloc::Layout;
use core::cell::{RefCell, UnsafeCell};
use core::future::poll_fn;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use core::task::{Poll, Waker};

use helios_hal::dma::{DeviceAddress, DmaAddressing, DmaBuffer, DmaError, DmaMemory, DmaSpaceMark};
use helios_hal::io::{IoError, IoResult};
use helios_hal::iommu::DmaAccess;
use helios_hal::tagging::{AllocationTags, Tag, TagSet};
use spin::Mutex;

use crate::bus::{DeviceBus, IdentityDmaPool};
use crate::transport::{DeviceStatus, DeviceType, InterruptStatus, VirtioTransport};

const REG_MAGIC_VALUE: usize = 0x000;
const REG_VERSION: usize = 0x004;
const REG_DEVICE_ID: usize = 0x008;
const REG_DEVICE_FEATURES: usize = 0x010;
const REG_DEVICE_FEATURES_SEL: usize = 0x014;
const REG_QUEUE_NUM_MAX: usize = 0x034;
const REG_CONFIG_SPACE: usize = 0x100;
const MAGIC_VALUE: u32 = 0x7472_6976;
const MODERN_VERSION: u32 = 2;
const REGISTER_WORDS: usize = 128;

/// Offsets in the select/sub-select configuration register file, as
/// `struct virtio_input_config` lays it out.
const CFG_SELECT: usize = 0;
const CFG_SUBSEL: usize = 1;
const CFG_SIZE: usize = 2;
const CFG_PAYLOAD: usize = 8;
const CFG_PAYLOAD_BYTES: usize = 128;

/// A virtio-mmio register file backed by an array.
pub(crate) struct MmioRegisterBus {
    registers: UnsafeCell<[u32; REGISTER_WORDS]>,
    offered_features: u64,
    dma: IdentityDmaPool,
}

impl MmioRegisterBus {
    pub(crate) fn new(device_type: DeviceType, offered_features: u64) -> Self {
        let mut registers = [0_u32; REGISTER_WORDS];
        registers[REG_MAGIC_VALUE / 4] = MAGIC_VALUE;
        registers[REG_VERSION / 4] = MODERN_VERSION;
        registers[REG_DEVICE_ID / 4] = device_type as u32;
        registers[REG_QUEUE_NUM_MAX / 4] = 16;
        registers[REG_CONFIG_SPACE / 4] = 0xfeed_beef;
        Self {
            registers: UnsafeCell::new(registers),
            offered_features,
            dma: IdentityDmaPool,
        }
    }

    /// The last value written to (or preset in) `offset`.
    pub(crate) fn register(&self, offset: usize) -> u32 {
        // SAFETY: no concurrent `&mut` reference to `registers` exists; the
        // borrow is confined to copying this single `u32` register word.
        unsafe { (*self.registers.get())[offset / 4] }
    }
}

impl DeviceBus for MmioRegisterBus {
    type DmaPool = IdentityDmaPool;

    fn read_u16(&self, offset: usize) -> u16 {
        let word = self.read_u32(offset & !0x3);
        (word >> ((offset & 0x3) * 8)) as u16
    }

    fn read_u32(&self, offset: usize) -> u32 {
        if offset == REG_DEVICE_FEATURES {
            let half = self.register(REG_DEVICE_FEATURES_SEL);
            return match half {
                0 => self.offered_features as u32,
                1 => (self.offered_features >> 32) as u32,
                value => panic!("unexpected device feature selector {value}"),
            };
        }
        self.register(offset)
    }

    fn write_u8(&self, offset: usize, value: u8) {
        let word = offset & !0x3;
        let shift = (offset & 0x3) * 8;
        let current = self.read_u32(word) & !(0xff_u32 << shift);
        self.write_u32(word, current | (u32::from(value) << shift));
    }

    fn write_u32(&self, offset: usize, value: u32) {
        // SAFETY: no concurrent reference to `registers` exists; the mutable
        // borrow is confined to writing this single `u32` register word.
        unsafe {
            (*self.registers.get())[offset / 4] = value;
        }
    }

    fn dma(&self) -> &Self::DmaPool {
        &self.dma
    }
}

// SAFETY: `MmioRegisterBus` is a test register file whose accesses are
// sequentially ordered by the test harness and whose `IdentityDmaPool` is `Send`.
unsafe impl Send for MmioRegisterBus {}
// SAFETY: as above; register reads and writes do not race across threads.
unsafe impl Sync for MmioRegisterBus {}

/// Host-memory bus: virtqueue rings are ordinary heap allocations whose
/// DMA address is their virtual address, put through whatever platform
/// translation the test gave the bus.
pub(crate) struct HeapBus<P = IdentityDmaPool> {
    /// Wide enough for the largest device configuration a driver in
    /// this crate reads: virtio-input's select/sub-select register file
    /// ends at offset 0x88, and virtio-blk's structure at 0x40.
    config: UnsafeCell<[u32; 64]>,
    dma: P,
}

impl<P> HeapBus<P> {
    fn new(dma: P) -> Self {
        Self {
            config: UnsafeCell::new([0; 64]),
            dma,
        }
    }
}

impl<P: DmaMemory> DeviceBus for HeapBus<P> {
    fn read_u16(&self, offset: usize) -> u16 {
        let word = self.read_u32(offset & !0x3);
        (word >> ((offset & 0x3) * 8)) as u16
    }

    fn read_u32(&self, offset: usize) -> u32 {
        // SAFETY: no concurrent `&mut` reference to `config` exists; the borrow
        // is confined to copying this single `u32` word.
        unsafe { (*self.config.get())[offset / 4] }
    }

    fn write_u8(&self, offset: usize, value: u8) {
        let word = offset & !0x3;
        let shift = (offset & 0x3) * 8;
        let current = self.read_u32(word) & !(0xff_u32 << shift);
        self.write_u32(word, current | (u32::from(value) << shift));
    }

    fn write_u32(&self, offset: usize, value: u32) {
        // SAFETY: no concurrent reference to `config` exists; the mutable borrow
        // is confined to writing this single `u32` word.
        unsafe {
            (*self.config.get())[offset / 4] = value;
        }
    }

    type DmaPool = P;

    fn dma(&self) -> &Self::DmaPool {
        &self.dma
    }
}

// SAFETY: `P: Send` and test configuration register accesses to `config` are
// sequentially ordered by the test harness.
unsafe impl<P: Send> Send for HeapBus<P> {}
// SAFETY: `P: Sync` and test configuration register accesses to `config` do not
// race across threads.
unsafe impl<P: Sync> Sync for HeapBus<P> {}

/// How a [`FakeTransport`] presents itself to a driver.
pub(crate) struct FakeTransportConfig {
    pub(crate) device_type: DeviceType,
    pub(crate) offered_features: u64,
    pub(crate) queue_size: u16,
    pub(crate) supports_queue_reset: bool,
    /// Queue indices this device does not present. Selecting one reads
    /// a queue size of zero, which is how real hardware says "there is
    /// no queue here" — the only way a driver can tell that a device
    /// advertised more queues than it built.
    pub(crate) absent_queues: &'static [u16],
}

impl Default for FakeTransportConfig {
    fn default() -> Self {
        Self {
            device_type: DeviceType::Block,
            offered_features: crate::transport::VirtioFeatures::VERSION_1.bits(),
            queue_size: 8,
            supports_queue_reset: true,
            absent_queues: &[],
        }
    }
}

/// The areas a driver programmed for one virtqueue.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct QueueProgramming {
    pub(crate) index: u16,
    pub(crate) size: u16,
    pub(crate) descriptor_area: u64,
    pub(crate) driver_area: u64,
    pub(crate) device_area: u64,
}

#[derive(Default)]
struct FakeTransportLog {
    status: u32,
    driver_features: u64,
    kicks: Vec<u16>,
    notification_data: Vec<u32>,
    programmed: Vec<QueueProgramming>,
    resets: Vec<u16>,
    /// Whole-device resets the driver issued.
    driver_resets: usize,
    /// Whether the device drops `FEATURES_OK` from every status write.
    refuse_features_ok: bool,
    acknowledged_interrupts: usize,
    /// Interrupt status register the next acknowledgement reads and
    /// clears, as a device would present it.
    pending_interrupt: u32,
}

/// A platform with `PROCESSORS` processors, all of which report the
/// caller as running on processor zero.
///
/// A driver that picks a queue by processor only needs those two facts,
/// and a test that pins every request to one queue is what makes the
/// completions it plays back deterministic.
pub(crate) struct FakeAffinity<const PROCESSORS: usize>;

impl<const PROCESSORS: usize> crate::block::QueueAffinity for FakeAffinity<PROCESSORS> {
    fn current_processor(&self) -> usize {
        0
    }

    fn processor_count(&self) -> usize {
        PROCESSORS
    }
}

/// One-shot concurrent configuration update injected right after the
/// driver reads `trigger_offset`, modeling a host resize landing between
/// the two halves of a 64-bit configuration read.
struct PendingConfigTear {
    trigger_offset: usize,
    low_offset: usize,
    low_value: u32,
    high_offset: usize,
    high_value: u32,
    next_generation: u8,
}

/// A virtio transport that records everything a driver does to it.
pub(crate) struct FakeTransport<P = IdentityDmaPool> {
    bus: HeapBus<P>,
    device_type: DeviceType,
    /// What the device offers right now. Atomic so a test can have the
    /// device withdraw features between a reset and the driver's second
    /// handshake.
    offered_features: AtomicU64,
    queue_size: u16,
    supports_queue_reset: bool,
    absent_queues: &'static [u16],
    /// Where the device's configuration structure ends. A real device
    /// sizes it to the last feature it offers and answers any access
    /// that runs past the end with all-ones, so a test that sets this
    /// sees exactly what a driver reading a field with the wrong width
    /// would see.
    config_len: AtomicUsize,
    /// Configuration atomicity counter (virtio 1.2 §2.4).
    config_generation: AtomicU8,
    /// Optional one-shot tear triggered when the driver reads a config word.
    pending_tear: Mutex<Option<PendingConfigTear>>,
    /// The blocks a select/sub-select configuration register file
    /// answers with, keyed by the pair that selects them.
    ///
    /// virtio-input presents its whole self-description this way
    /// (virtio 1.2 §5.8.5), so a fake that only held a flat byte array
    /// could not present a device at all. Empty for every other device
    /// class, which leaves the flat array untouched.
    config_blocks: Mutex<Vec<(u8, u8, Vec<u8>)>>,
    /// The device's own memory windows, by region id, as a transport
    /// that publishes shared memory answers for them.
    shared_memory: Mutex<Vec<(u8, helios_hal::iommu::PhysicalRange)>>,
    log: Mutex<FakeTransportLog>,
}

impl FakeTransport {
    pub(crate) fn new(config: FakeTransportConfig) -> Self {
        Self::with_dma(config, IdentityDmaPool)
    }
}

impl<P: DmaMemory> FakeTransport<P> {
    /// A transport whose driver publishes addresses from `dma`.
    ///
    /// This is what a test uses to put a device behind a platform
    /// translation: the pool decides what kind of address the rings
    /// carry, and therefore what the feature handshake has to ask for.
    pub(crate) fn with_dma(config: FakeTransportConfig, dma: P) -> Self {
        Self {
            bus: HeapBus::new(dma),
            device_type: config.device_type,
            offered_features: AtomicU64::new(config.offered_features),
            queue_size: config.queue_size,
            supports_queue_reset: config.supports_queue_reset,
            absent_queues: config.absent_queues,
            config_len: AtomicUsize::new(usize::MAX),
            config_generation: AtomicU8::new(0),
            pending_tear: Mutex::new(None),
            config_blocks: Mutex::new(Vec::new()),
            shared_memory: Mutex::new(Vec::new()),
            log: Mutex::new(FakeTransportLog::default()),
        }
    }

    /// Publishes a shared-memory region under `id`, the way a device
    /// with a host-visible aperture does.
    pub(crate) fn set_shared_memory_region(
        &self,
        id: u8,
        region: helios_hal::iommu::PhysicalRange,
    ) {
        self.shared_memory.lock().push((id, region));
    }

    /// Makes the device stop offering the features in `mask`, the way a
    /// device model that changed under a resumed guest does.
    pub(crate) fn withdraw_features(&self, mask: u64) {
        self.offered_features.fetch_and(!mask, Ordering::Relaxed);
    }

    /// Makes the device offer the features in `mask` as well.
    pub(crate) fn offer_features(&self, mask: u64) {
        self.offered_features.fetch_or(mask, Ordering::Relaxed);
    }

    /// Makes the device clear `FEATURES_OK` when the driver sets it, the
    /// way a device that dislikes the selection does.
    pub(crate) fn refuse_features_ok(&self) {
        self.log.lock().refuse_features_ok = true;
    }

    /// Plays the host resetting the device behind the driver's back: the
    /// status the driver wrote is gone. The queue and feature state the
    /// driver programmed is whatever the next handshake writes again.
    pub(crate) fn reset_behind_the_driver(&self) {
        self.log.lock().status = 0;
    }

    /// How many times the driver itself reset the device.
    pub(crate) fn driver_reset_count(&self) -> usize {
        self.log.lock().driver_resets
    }

    /// Ends the device configuration structure at `len` bytes, the way
    /// a device that offers nothing past a given feature does.
    pub(crate) fn bound_config_len(&self, len: usize) {
        self.config_len.store(len, Ordering::Relaxed);
    }

    fn config_access_fits(&self, offset: usize, width: usize) -> bool {
        offset + width <= self.config_len.load(Ordering::Relaxed)
    }

    /// The feature word the driver wrote back to the device.
    pub(crate) fn driver_features(&self) -> u64 {
        self.log.lock().driver_features
    }

    /// Number of queue kicks the driver issued.
    pub(crate) fn kick_count(&self) -> usize {
        self.log.lock().kicks.len()
    }

    /// Every VIRTIO_F_NOTIFICATION_DATA payload the driver published.
    pub(crate) fn notification_data(&self) -> Vec<u32> {
        self.log.lock().notification_data.clone()
    }

    /// Every queue programming the driver performed, in order.
    pub(crate) fn programmed_queues(&self) -> Vec<QueueProgramming> {
        self.log.lock().programmed.clone()
    }

    /// Every queue index the driver reset, in order.
    pub(crate) fn queue_resets(&self) -> Vec<u16> {
        self.log.lock().resets.clone()
    }

    /// Raises an interrupt with `status` in the device's interrupt
    /// status register; the driver's acknowledgement reads and clears
    /// it.
    pub(crate) fn raise_interrupt(&self, status: u32) {
        self.log.lock().pending_interrupt |= status;
    }

    /// Number of interrupts the driver acknowledged.
    pub(crate) fn acknowledged_interrupts(&self) -> usize {
        self.log.lock().acknowledged_interrupts
    }

    /// Advances the device's configuration generation counter by one and
    /// returns the new value (virtio 1.2 §2.4).
    pub(crate) fn bump_config_generation(&self) -> u8 {
        self.config_generation
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1)
    }

    /// Arms a one-shot concurrent configuration change that fires
    /// immediately after the driver reads `trigger_offset`.
    pub(crate) fn arm_config_tear(
        &self,
        trigger_offset: usize,
        low_offset: usize,
        low_value: u32,
        high_offset: usize,
        high_value: u32,
        next_generation: u8,
    ) {
        *self.pending_tear.lock() = Some(PendingConfigTear {
            trigger_offset,
            low_offset,
            low_value,
            high_offset,
            high_value,
            next_generation,
        });
    }

    /// Presets one 32-bit device configuration field.
    pub(crate) fn set_config_u32(&self, offset: usize, value: u32) {
        self.bus.write_u32(offset, value);
    }

    /// Presets one 16-bit device configuration field, which may sit in
    /// either half of a configuration word.
    pub(crate) fn set_config_u16(&self, offset: usize, value: u16) {
        let word = offset & !0x3;
        let shift = (offset & 0x3) * 8;
        let mut current = self.bus.read_u32(word);
        current &= !(0xffff_u32 << shift);
        current |= u32::from(value) << shift;
        self.bus.write_u32(word, current);
    }

    /// Presets what the configuration register file answers for one
    /// `(select, subsel)` pair.
    ///
    /// A pair with no block answers a size of zero, which is how a real
    /// device says it does not support the question.
    pub(crate) fn set_config_block(&self, select: u8, subsel: u8, payload: &[u8]) {
        let mut blocks = self.config_blocks.lock();
        blocks.retain(|(block_select, block_subsel, _)| {
            (*block_select, *block_subsel) != (select, subsel)
        });
        blocks.push((select, subsel, payload.to_vec()));
    }

    /// Answers the currently selected pair, the way a device refills
    /// its configuration structure when the driver writes the
    /// selectors.
    fn publish_selected_block(&self) {
        let blocks = self.config_blocks.lock();
        if blocks.is_empty() {
            return;
        }
        let select = self.bus.read_u8(CFG_SELECT);
        let subsel = self.bus.read_u8(CFG_SUBSEL);
        let payload = blocks
            .iter()
            .find(|(block_select, block_subsel, _)| {
                *block_select == select && *block_subsel == subsel
            })
            .map(|(_, _, payload)| payload.as_slice())
            .unwrap_or(&[]);
        self.bus.write_u8(
            CFG_SIZE,
            u8::try_from(payload.len()).expect("a configuration block fits its size field"),
        );
        for offset in 0..CFG_PAYLOAD_BYTES {
            self.bus.write_u8(
                CFG_PAYLOAD + offset,
                payload.get(offset).copied().unwrap_or(0),
            );
        }
    }

    /// Presets one 8-bit device configuration field.
    pub(crate) fn set_config_u8(&self, offset: usize, value: u8) {
        let word = offset & !0x3;
        let shift = (offset & 0x3) * 8;
        let mut current = self.bus.read_u32(word);
        current &= !(0xff_u32 << shift);
        current |= u32::from(value) << shift;
        self.bus.write_u32(word, current);
    }
}

impl<P: DmaMemory> VirtioTransport for FakeTransport<P> {
    type Bus = HeapBus<P>;

    fn bus(&self) -> &Self::Bus {
        &self.bus
    }

    fn device_type(&self) -> DeviceType {
        self.device_type
    }

    fn reset(&self) {
        let mut log = self.log.lock();
        log.status = 0;
        log.driver_resets += 1;
    }

    fn status(&self) -> DeviceStatus {
        DeviceStatus::from_bits_retain(self.log.lock().status)
    }

    fn set_status(&self, status: DeviceStatus) {
        let mut log = self.log.lock();
        log.status = if log.refuse_features_ok {
            (status - DeviceStatus::FEATURES_OK).bits()
        } else {
            status.bits()
        };
    }

    fn device_features(&self) -> u64 {
        self.offered_features.load(Ordering::Relaxed)
    }

    fn set_driver_features(&self, features: u64) {
        self.log.lock().driver_features = features;
    }

    fn queue_max_size(&self, index: u16) -> u16 {
        if self.absent_queues.contains(&index) {
            return 0;
        }
        self.queue_size
    }

    fn set_queue(
        &self,
        index: u16,
        size: u16,
        descriptor_area: u64,
        driver_area: u64,
        device_area: u64,
    ) {
        self.log.lock().programmed.push(QueueProgramming {
            index,
            size,
            descriptor_area,
            driver_area,
            device_area,
        });
    }

    fn notify_queue(&self, index: u16) {
        self.log.lock().kicks.push(index);
    }

    fn notify_queue_with_data(&self, index: u16, data: u32) {
        let mut log = self.log.lock();
        log.kicks.push(index);
        log.notification_data.push(data);
    }

    fn supports_queue_reset(&self) -> bool {
        self.supports_queue_reset
    }

    fn reset_queue(&self, index: u16) -> IoResult<()> {
        if !self.supports_queue_reset {
            return Err(IoError::Unsupported);
        }
        self.log.lock().resets.push(index);
        Ok(())
    }

    fn ack_interrupt(&self) -> InterruptStatus {
        let mut log = self.log.lock();
        log.acknowledged_interrupts += 1;
        InterruptStatus::from_isr(core::mem::take(&mut log.pending_interrupt))
    }

    fn config_generation(&self) -> u8 {
        self.config_generation.load(Ordering::Acquire)
    }

    fn read_config_u8(&self, offset: usize) -> u8 {
        if !self.config_access_fits(offset, 1) {
            return u8::MAX;
        }
        self.bus.read_u8(offset)
    }

    fn read_config_u16(&self, offset: usize) -> u16 {
        if !self.config_access_fits(offset, 2) {
            return u16::MAX;
        }
        self.bus.read_u16(offset)
    }

    fn read_config_u32(&self, offset: usize) -> u32 {
        if !self.config_access_fits(offset, 4) {
            return u32::MAX;
        }
        let value = self.bus.read_u32(offset);
        let mut tear_slot = self.pending_tear.lock();
        if tear_slot
            .as_ref()
            .is_some_and(|tear| tear.trigger_offset == offset)
            && let Some(tear) = tear_slot.take()
        {
            self.bus.write_u32(tear.low_offset, tear.low_value);
            self.bus.write_u32(tear.high_offset, tear.high_value);
            self.config_generation
                .store(tear.next_generation, Ordering::Release);
        }
        value
    }

    fn write_config_u32(&self, offset: usize, value: u32) {
        self.bus.write_u32(offset, value);
    }

    fn write_config_u8(&self, offset: usize, value: u8) {
        self.bus.write_u8(offset, value);
        if offset == CFG_SELECT || offset == CFG_SUBSEL {
            self.publish_selected_block();
        }
    }

    fn shared_memory_region(&self, id: u8) -> Option<helios_hal::iommu::PhysicalRange> {
        self.shared_memory
            .lock()
            .iter()
            .find(|(published, _)| *published == id)
            .map(|(_, region)| *region)
    }
}

/// How long an allocation of a test pool lives, as its caller asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lifetime {
    /// [`DmaMemory::allocate_resident`]: for the life of the device.
    Resident,
    /// [`DmaMemory::allocate`]: carried by a request and given back.
    PerRequest,
}

/// One allocation a test pool served: what a driver asked for, so a test
/// can assert how long its memory lives and which way the device moves it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Allocation {
    pub(crate) lifetime: Lifetime,
    pub(crate) access: DmaAccess,
    pub(crate) bytes: usize,
}

/// The allocations a test pool served, in order.
#[derive(Default)]
struct AllocationLog(Mutex<Vec<Allocation>>);

impl AllocationLog {
    fn record(&self, lifetime: Lifetime, access: DmaAccess, layout: Layout) {
        self.0.lock().push(Allocation {
            lifetime,
            access,
            bytes: layout.size(),
        });
    }

    fn snapshot(&self) -> Vec<Allocation> {
        self.0.lock().clone()
    }
}

/// Where the device-visible window of a [`WindowDmaPool`] starts.
///
/// Any value below 16 TiB keeps the window's 4 KiB frame numbers inside
/// the 32 bits the balloon protocol carries; starting above 4 GiB also
/// keeps a test from mistaking a small offset for a host pointer.
pub(crate) const DEVICE_WINDOW_BASE: u64 = 1 << 32;

#[derive(Clone, Copy)]
struct SendMutPtr(*mut u8);

// SAFETY: test-only DMA provenance table tracks allocations owned by tests for
// the duration of simulated device DMA transfers.
unsafe impl Send for SendMutPtr {}
// SAFETY: synchronized via `DMA_PROVENANCE`'s mutex.
unsafe impl Sync for SendMutPtr {}

struct DmaProvenanceTable {
    live: BTreeMap<usize, (SendMutPtr, usize)>,
    transient: BTreeMap<usize, (SendMutPtr, usize, bool)>,
}

impl DmaProvenanceTable {
    const fn new() -> Self {
        Self {
            live: BTreeMap::new(),
            transient: BTreeMap::new(),
        }
    }
}

static DMA_PROVENANCE: Mutex<DmaProvenanceTable> = Mutex::new(DmaProvenanceTable::new());

/// Registers a live heap-allocated DMA region so test device fakes can resolve
/// its numeric `DeviceAddress` back to a pointer with full provenance under
/// `-Zmiri-strict-provenance`.
pub(crate) fn register_dma_allocation(ptr: *mut u8, len: usize) {
    if len == 0 {
        return;
    }
    let start = ptr.addr();
    let mut table = DMA_PROVENANCE.lock();
    table.live.insert(start, (SendMutPtr(ptr), len));
}

/// Unregisters a heap-allocated DMA region on drop.
pub(crate) fn unregister_dma_allocation(start: usize) {
    let mut table = DMA_PROVENANCE.lock();
    table.live.remove(&start);
}

/// Registers a transient caller-owned buffer submitted to a test virtqueue
/// (when not already covered by a live DMA allocation).
///
/// `writable` records whether `ptr` carries write provenance (derived from
/// `&mut [u8]`); a subsequent read-only registration of the same range (for
/// example inside `DmaMemory::device_range(&[u8])`) preserves an existing
/// writable entry rather than downgrading it to `SharedReadOnly`.
pub(crate) fn register_transient_dma(ptr: *mut u8, len: usize, writable: bool) {
    if len == 0 {
        return;
    }
    let start = ptr.addr();
    let end = start + len;
    let mut table = DMA_PROVENANCE.lock();
    if let Some((&base, &(_, region_len))) = table.live.range(..=start).next_back()
        && end <= base + region_len
    {
        return;
    }
    if !writable
        && let Some((&base, &(_, region_len, existing_writable))) =
            table.transient.range(..=start).next_back()
        && existing_writable
        && end <= base + region_len
    {
        return;
    }
    // Evict any stale transient entries overlapping `start..end`. Because
    // `table.transient` maintains non-overlapping ranges sorted by start
    // address, only the immediate predecessor (`< start`) and entries whose
    // start lies in `start..end` can overlap.
    if let Some((&base, &(_, region_len, _))) = table.transient.range(..start).next_back()
        && base + region_len > start
    {
        table.transient.remove(&base);
    }
    while let Some((&base, _)) = table.transient.range(start..end).next() {
        table.transient.remove(&base);
    }
    table
        .transient
        .insert(start, (SendMutPtr(ptr), len, writable));
}

/// Resolves a host-backed DMA address `addr..addr + len` back to a raw pointer
/// preserving the backing allocation's provenance.
pub(crate) fn dma_ptr_for(addr: u64, len: usize) -> *mut u8 {
    let target = usize::try_from(addr).expect("DMA address fits in usize");
    let end = target.checked_add(len).expect("DMA range overflowed");
    let table = DMA_PROVENANCE.lock();
    if let Some((&base, &(SendMutPtr(base_ptr), region_len))) =
        table.live.range(..=target).next_back()
        && end <= base + region_len
    {
        // SAFETY: `target - base <= region_len` stays inside the registered
        // live allocation `base_ptr..base_ptr + region_len`.
        return unsafe { base_ptr.add(target - base) };
    }
    if let Some((&base, &(SendMutPtr(base_ptr), region_len, _))) =
        table.transient.range(..=target).next_back()
        && end <= base + region_len
    {
        // SAFETY: `target - base <= region_len` stays inside the registered
        // transient buffer `base_ptr..base_ptr + region_len`.
        return unsafe { base_ptr.add(target - base) };
    }
    panic!("no registered test DMA provenance covers {addr:#x}..{end:#x}");
}

struct RawArenaStorage {
    ptr: NonNull<u8>,
    layout: Layout,
    usable_len: usize,
}

// SAFETY: `RawArenaStorage` uniquely owns its heap allocation.
unsafe impl Send for RawArenaStorage {}
// SAFETY: bump allocations hand out disjoint byte ranges from `ptr`.
unsafe impl Sync for RawArenaStorage {}

impl RawArenaStorage {
    fn alloc_page_aligned(usable_len: usize) -> Self {
        let alloc_size = usable_len
            .max(PAGE_ALIGNMENT)
            .next_multiple_of(PAGE_ALIGNMENT);
        let layout =
            Layout::from_size_align(alloc_size, PAGE_ALIGNMENT).expect("test arena layout fits");
        // SAFETY: `alloc_size >= PAGE_ALIGNMENT > 0`.
        let ptr = unsafe { alloc::alloc::alloc_zeroed(layout) };
        let ptr = NonNull::new(ptr).expect("test arena allocation failed");
        register_dma_allocation(ptr.as_ptr(), layout.size());
        Self {
            ptr,
            layout,
            usable_len,
        }
    }

    fn base_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    fn base_addr(&self) -> usize {
        self.ptr.as_ptr().addr()
    }
}

impl Drop for RawArenaStorage {
    fn drop(&mut self) {
        unregister_dma_allocation(self.ptr.as_ptr().addr());
        // SAFETY: `self.ptr` was allocated in `alloc_page_aligned` with `self.layout`.
        unsafe { alloc::alloc::dealloc(self.ptr.as_ptr(), self.layout) };
    }
}

/// Where the storage behind a [`WindowDmaPool`] lives and how much of it
/// has been handed out.
struct WindowArena {
    storage: RawArenaStorage,
    /// Bytes of the storage, from the page-aligned base, the device
    /// window covers. Storage past it is real memory the device cannot
    /// reach, which lets a test build a slice that straddles the end.
    window: usize,
    next: AtomicUsize,
    allocations: AllocationLog,
}

/// A DMA pool that carves its buffers — ring memory and the pages a
/// test posts alike — out of one arena and publishes them as a compact
/// device address window starting at [`DEVICE_WINDOW_BASE`].
///
/// [`IdentityDmaPool`] hands a device the host heap addresses as they
/// are, which a Linux heap places far above the 32-bit page-frame space
/// some devices count in. Tests of such devices take the memory whose
/// frame numbers matter from this pool instead, and the window keeps
/// those small no matter where the host placed the arena; memory from
/// anywhere else still translates identically. The pool is a bump
/// allocator: nothing is ever freed, which is fine for a test's few
/// kilobytes.
#[derive(Clone)]
pub(crate) struct WindowDmaPool {
    arena: Arc<WindowArena>,
}

pub(crate) struct WindowDmaBuffer {
    ptr: NonNull<u8>,
    len: usize,
    device_address: DeviceAddress,
}

// SAFETY: the buffer names a disjoint range of `WindowArena` memory, which the
// test keeps alive via `WindowDmaPool` for as long as any buffer is in use.
unsafe impl Send for WindowDmaBuffer {}
// SAFETY: as above; shared access is read-only and mutable access requires `&mut self`.
unsafe impl Sync for WindowDmaBuffer {}

impl WindowDmaPool {
    /// A pool over `size` bytes, page aligned at the start.
    pub(crate) fn new(size: usize) -> Self {
        Self::with_unmapped_tail(size, 0)
    }

    /// A pool whose window covers `size` bytes and is followed by
    /// `tail` bytes of memory the device cannot reach.
    pub(crate) fn with_unmapped_tail(size: usize, tail: usize) -> Self {
        Self {
            arena: Arc::new(WindowArena {
                storage: RawArenaStorage::alloc_page_aligned(size + tail),
                window: size,
                next: AtomicUsize::new(0),
                allocations: AllocationLog::default(),
            }),
        }
    }

    /// Every allocation the pool served, in order.
    pub(crate) fn allocations(&self) -> Vec<Allocation> {
        self.arena.allocations.snapshot()
    }

    /// A slice of real memory that starts `inside` bytes before the end
    /// of the window and runs `outside` bytes past it.
    pub(crate) fn straddling_the_window_end(&self, inside: usize, outside: usize) -> &[u8] {
        let start_offset = self.arena_len() - inside;
        assert!(
            inside <= self.arena_len()
                && self.arena_len() + outside <= self.arena.storage.usable_len
        );
        // SAFETY: `start_offset` stays within `self.arena.storage`, which the
        // arena owns for as long as `self` lives.
        let ptr = unsafe { self.arena.storage.base_ptr().add(start_offset) };
        // SAFETY: `ptr..ptr + inside + outside` lies within the zero-initialized
        // arena storage and is not concurrently mutated.
        unsafe { core::slice::from_raw_parts(ptr, inside + outside) }
    }

    fn arena_base(&self) -> usize {
        self.arena.storage.base_addr()
    }

    fn arena_len(&self) -> usize {
        self.arena.window
    }

    /// A zeroed, page-aligned buffer of `pages` 4 KiB pages.
    pub(crate) fn pages(&self, pages: usize) -> WindowDmaBuffer {
        let layout = Layout::from_size_align(pages * PAGE_ALIGNMENT, PAGE_ALIGNMENT)
            .expect("a page count small enough for a test");
        self.allocate(layout, DmaAccess::READ | DmaAccess::WRITE)
            .expect("the test arena is large enough for its pages")
    }
}

const PAGE_ALIGNMENT: usize = 4096;

impl WindowDmaPool {
    fn carve(
        &self,
        layout: Layout,
        access: DmaAccess,
        lifetime: Lifetime,
    ) -> Result<WindowDmaBuffer, DmaError> {
        let exhausted = DmaError::Exhausted {
            bytes: layout.size(),
        };
        let mut offset = 0;
        let taken = self.arena.next.try_update(
            core::sync::atomic::Ordering::SeqCst,
            core::sync::atomic::Ordering::SeqCst,
            |next| {
                offset = next.next_multiple_of(layout.align());
                let end = offset.checked_add(layout.size())?;
                (end <= self.arena_len()).then_some(end)
            },
        );
        taken.map_err(|_| exhausted)?;
        // SAFETY: `offset + layout.size() <= self.arena_len() <= storage.layout.size()`,
        // so `offset` stays within the page-aligned arena storage.
        let ptr =
            NonNull::new(unsafe { self.arena.storage.base_ptr().add(offset) }).ok_or(exhausted)?;
        self.arena.allocations.record(lifetime, access, layout);
        Ok(WindowDmaBuffer {
            ptr,
            len: layout.size(),
            device_address: DeviceAddress::new(DEVICE_WINDOW_BASE + offset as u64),
        })
    }
}

impl DmaMemory for WindowDmaPool {
    type Buffer = WindowDmaBuffer;
    type ForeignMapping = DeviceAddress;

    fn allocate_resident(
        &self,
        layout: Layout,
        access: DmaAccess,
    ) -> Result<Self::Buffer, DmaError> {
        self.carve(layout, access, Lifetime::Resident)
    }

    fn allocate(&self, layout: Layout, access: DmaAccess) -> Result<Self::Buffer, DmaError> {
        self.carve(layout, access, Lifetime::PerRequest)
    }

    /// The arena is carved once and never reused, so its bytes are
    /// zero here as well; the contract promises nothing about them.
    fn allocate_overwritten(
        &self,
        layout: Layout,
        access: DmaAccess,
    ) -> Result<Self::Buffer, DmaError> {
        self.carve(layout, access, Lifetime::PerRequest)
    }

    fn max_run_bytes(&self) -> usize {
        self.arena_len()
    }

    fn want_space(&self) -> DmaSpaceMark {
        DmaSpaceMark::new(0)
    }

    async fn space_changed(&self, _mark: DmaSpaceMark) {}

    fn short_of_space(&self) -> bool {
        false
    }

    fn space_mark(&self) -> DmaSpaceMark {
        DmaSpaceMark::new(0)
    }

    /// Arena memory translates into the window, and a slice that starts
    /// in the window has to end in it. Everything that starts outside —
    /// a request header a driver builds on its stack, say — keeps its
    /// host address, the way a kernel's linear map would.
    fn device_range(&self, bytes: &[u8]) -> Result<DeviceAddress, DmaError> {
        let host = bytes.as_ptr() as usize;
        match host.checked_sub(self.arena_base()) {
            Some(offset) if offset < self.arena_len() => {
                if bytes.len() > self.arena_len() - offset {
                    return Err(DmaError::Unreachable {
                        address: host,
                        bytes: bytes.len(),
                    });
                }
                Ok(DeviceAddress::new(DEVICE_WINDOW_BASE + offset as u64))
            }
            _ => Ok(DeviceAddress::new(host as u64)),
        }
    }

    fn map_foreign(
        &self,
        range: helios_hal::iommu::PhysicalRange,
        _access: DmaAccess,
    ) -> Result<Self::ForeignMapping, DmaError> {
        Ok(DeviceAddress::new(range.start))
    }

    fn physical_address(&self, bytes: &[u8]) -> Result<u64, DmaError> {
        self.device_range(bytes).map(DeviceAddress::get)
    }

    fn addressing(&self) -> DmaAddressing {
        DmaAddressing::Physical
    }
}

/// How much memory a [`ConfinedDmaPool`] carves buffers from. Every
/// driver test's rings, slots and caller buffers fit in it. Under Miri,
/// use a smaller arena to avoid tracking shadow state across 4 MiB per test.
#[cfg(miri)]
pub(crate) const CONFINED_ARENA_BYTES: usize = 512 << 10;
#[cfg(not(miri))]
pub(crate) const CONFINED_ARENA_BYTES: usize = 4 << 20;

/// What a [`ConfinedDmaPool`] writes into memory that
/// [`DmaMemory::allocate_overwritten`] leaves unspecified.
pub(crate) const UNSPECIFIED_BYTE: u8 = 0xa5;

/// Where the storage behind a [`ConfinedDmaPool`] lives and how much has
/// been handed out.
struct ConfinedArena {
    storage: RawArenaStorage,
    next: AtomicUsize,
    /// Every buffer that was dropped, as `(start, len)`: memory the pool
    /// would be free to hand out again. The arena never does, so a test
    /// can ask afterwards whether a device wrote into memory its owner had
    /// already given back.
    released: Mutex<Vec<(usize, usize)>>,
    allocations: AllocationLog,
    /// Per-request allocations not dropped yet.
    live_requests: AtomicUsize,
    /// Most per-request allocations that may be live at once;
    /// `usize::MAX` is no limit. A refused allocation is
    /// [`DmaError::Exhausted`].
    request_limit: AtomicUsize,
    /// The space signal's generation: moves forward whenever a
    /// per-request allocation is dropped.
    space: AtomicU64,
    /// Tasks parked on the signal.
    space_waiters: Mutex<Vec<Waker>>,
    /// Runs once, right after the pool decides to refuse an allocation
    /// and before it answers: whatever a free or a signal can do between
    /// a refusal and the caller's declaration that it will wait.
    on_refusal: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// An error every per-request allocation is refused with.
    refusal: Mutex<Option<DmaError>>,
}

/// A DMA pool that reaches only the memory it handed out.
///
/// Rings, control slots and the buffers a test posts all come out of one
/// arena, and a device address is the host address, so the test's device
/// side can read a chain by dereferencing its descriptors. What the pool
/// refuses is what a confined device could not reach: a slice anywhere
/// else, whether a stack array, a heap `Vec` or a future's frame, and one
/// that starts inside the arena and runs past what was allocated. A
/// driver that submits a request header from its future therefore fails
/// its test with [`DmaError::Unreachable`] instead of passing because the
/// host happened to map the stack.
///
/// [`ConfinedDmaPool::foreign_range`] still answers every physical run
/// with itself: pinned runs belong to a guest and have no device window
/// until the pins are mapped per device.
#[derive(Clone)]
pub(crate) struct ConfinedDmaPool {
    arena: Arc<ConfinedArena>,
}

pub(crate) struct ConfinedDmaBuffer {
    ptr: NonNull<u8>,
    len: usize,
    /// Where the buffer reports itself released when it drops.
    arena: Arc<ConfinedArena>,
    /// Whether it is a per-request allocation, which counts against the
    /// pool's request limit and raises its space signal when dropped.
    per_request: bool,
}

impl Drop for ConfinedDmaBuffer {
    fn drop(&mut self) {
        self.arena
            .released
            .lock()
            .push((self.ptr.as_ptr() as usize, self.len));
        if self.per_request {
            self.arena.live_requests.fetch_sub(1, Ordering::SeqCst);
            self.arena.space.fetch_add(1, Ordering::SeqCst);
            let waiters = core::mem::take(&mut *self.arena.space_waiters.lock());
            for waiter in waiters {
                waiter.wake();
            }
        }
    }
}

// SAFETY: the buffer names memory owned by the pool's arena, which the
// test keeps alive for as long as any buffer is in use.
unsafe impl Send for ConfinedDmaBuffer {}
// SAFETY: as above.
unsafe impl Sync for ConfinedDmaBuffer {}

impl ConfinedDmaPool {
    pub(crate) fn new(size: usize) -> Self {
        Self {
            arena: Arc::new(ConfinedArena {
                storage: RawArenaStorage::alloc_page_aligned(size),
                next: AtomicUsize::new(0),
                released: Mutex::new(Vec::new()),
                allocations: AllocationLog::default(),
                live_requests: AtomicUsize::new(0),
                request_limit: AtomicUsize::new(usize::MAX),
                space: AtomicU64::new(0),
                space_waiters: Mutex::new(Vec::new()),
                on_refusal: Mutex::new(None),
                refusal: Mutex::new(None),
            }),
        }
    }

    /// Per-request allocations that were not dropped yet.
    pub(crate) fn live_requests(&self) -> usize {
        self.arena.live_requests.load(Ordering::SeqCst)
    }

    /// Lets `more` per-request allocations through beyond the ones live
    /// now, and refuses the next with [`DmaError::Exhausted`] until one
    /// of them is dropped.
    pub(crate) fn admit_only(&self, more: usize) {
        self.arena
            .request_limit
            .store(self.live_requests() + more, Ordering::SeqCst);
    }

    /// Runs `hook` once, right after the pool next decides to refuse an
    /// allocation and before it answers the caller.
    pub(crate) fn on_refusal(&self, hook: impl FnOnce() + Send + 'static) {
        *self.arena.on_refusal.lock() = Some(Box::new(hook));
    }

    fn base(&self) -> usize {
        self.arena.storage.base_addr()
    }

    /// A zeroed buffer of `bytes` bytes the device can reach, for the
    /// memory a caller hands a driver to read from or write into.
    pub(crate) fn buffer(&self, bytes: usize) -> ConfinedDmaBuffer {
        let layout = Layout::from_size_align(bytes, 16).expect("a buffer size a test can ask for");
        self.allocate(layout, DmaAccess::READ | DmaAccess::WRITE)
            .expect("the confined test arena has room for the buffer")
    }

    /// Whether `bytes` lies wholly inside memory this pool handed out.
    pub(crate) fn reaches(&self, bytes: &[u8]) -> bool {
        self.reaches_range(bytes.as_ptr() as u64, bytes.len())
    }

    /// Whether the `len` bytes at device address `address`, which is the
    /// host address here, lie wholly inside memory this pool handed out.
    pub(crate) fn reaches_range(&self, address: u64, len: usize) -> bool {
        let start = address as usize;
        let handed_out = self.base() + self.arena.next.load(Ordering::SeqCst);
        start >= self.base() && start.checked_add(len).is_some_and(|end| end <= handed_out)
    }

    /// Refuses every per-request allocation from now on with `error`.
    pub(crate) fn refuse_requests_with(&self, error: DmaError) {
        *self.arena.refusal.lock() = Some(error);
    }

    /// Whether any of the `len` bytes at device address `address` belong
    /// to a buffer that has been dropped: a write there is a write into
    /// memory its owner already gave back.
    pub(crate) fn is_released(&self, address: u64, len: usize) -> bool {
        let start = address as usize;
        let end = start + len;
        self.arena
            .released
            .lock()
            .iter()
            .any(|&(freed, freed_len)| start < freed + freed_len && freed < end)
    }

    /// Plays a device that writes `response` into the writable buffers of
    /// chain `token` of `queue`, after checking that every byte it is
    /// about to write still belongs to a live buffer.
    ///
    /// # Panics
    ///
    /// When a writable descriptor names memory that was released: the
    /// driver let a buffer go while the device could still write it.
    pub(crate) fn respond_into_live_memory<T: VirtioTransport>(
        &self,
        queue: &crate::queue::VirtQueue<T>,
        token: u16,
        response: &[u8],
    ) -> u32 {
        for (address, len, writable) in queue.device_chain(token) {
            if writable {
                assert!(
                    !self.is_released(address, len as usize),
                    "the device would write {len} bytes at {address:#x}, memory that was already released"
                );
            }
        }
        queue.device_respond(token, response)
    }
}

impl ConfinedDmaPool {
    fn carve(
        &self,
        layout: Layout,
        access: DmaAccess,
        lifetime: Lifetime,
        poison: bool,
    ) -> Result<ConfinedDmaBuffer, DmaError> {
        let exhausted = DmaError::Exhausted {
            bytes: layout.size(),
        };
        let per_request = lifetime == Lifetime::PerRequest;
        if per_request {
            if let Some(error) = *self.arena.refusal.lock() {
                return Err(error);
            }
            let limit = self.arena.request_limit.load(Ordering::SeqCst);
            let admitted =
                self.arena
                    .live_requests
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |live| {
                        (live < limit).then_some(live + 1)
                    });
            if admitted.is_err() {
                self.refuse();
                return Err(exhausted);
            }
        }
        let align = layout.align().max(1);
        let mut offset = 0;
        let carved = self
            .arena
            .next
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |next| {
                offset = next.next_multiple_of(align);
                let end = offset.checked_add(layout.size())?;
                (end <= self.arena.storage.usable_len).then_some(end)
            });
        if carved.is_err() {
            if per_request {
                self.arena.live_requests.fetch_sub(1, Ordering::SeqCst);
            }
            return Err(exhausted);
        }
        // SAFETY: `offset + layout.size() <= self.arena.storage.usable_len`,
        // so `offset` stays within the page-aligned arena allocation.
        let ptr =
            NonNull::new(unsafe { self.arena.storage.base_ptr().add(offset) }).ok_or(exhausted)?;
        if poison {
            // SAFETY: the bump allocator just handed this task `layout.size()`
            // bytes of the arena, which nothing else names yet. The poison
            // is what an unspecified byte looks like: a test that reads one
            // sees it.
            unsafe { ptr.as_ptr().write_bytes(UNSPECIFIED_BYTE, layout.size()) };
        }
        self.arena.allocations.record(lifetime, access, layout);
        Ok(ConfinedDmaBuffer {
            ptr,
            len: layout.size(),
            arena: self.arena.clone(),
            per_request,
        })
    }

    /// Runs the refusal hook, once.
    fn refuse(&self) {
        let hook = self.arena.on_refusal.lock().take();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Every allocation the pool served, in order.
    pub(crate) fn allocations(&self) -> Vec<Allocation> {
        self.arena.allocations.snapshot()
    }
}

impl DmaMemory for ConfinedDmaPool {
    type Buffer = ConfinedDmaBuffer;
    type ForeignMapping = DeviceAddress;

    fn allocate_resident(
        &self,
        layout: Layout,
        access: DmaAccess,
    ) -> Result<Self::Buffer, DmaError> {
        self.carve(layout, access, Lifetime::Resident, false)
    }

    fn allocate(&self, layout: Layout, access: DmaAccess) -> Result<Self::Buffer, DmaError> {
        self.carve(layout, access, Lifetime::PerRequest, false)
    }

    /// The memory comes back poisoned with [`UNSPECIFIED_BYTE`], so a
    /// driver that lets a byte it never wrote reach a caller or a device
    /// fails the test that looks.
    fn allocate_overwritten(
        &self,
        layout: Layout,
        access: DmaAccess,
    ) -> Result<Self::Buffer, DmaError> {
        self.carve(layout, access, Lifetime::PerRequest, true)
    }

    fn max_run_bytes(&self) -> usize {
        self.arena.storage.usable_len
    }

    fn want_space(&self) -> DmaSpaceMark {
        DmaSpaceMark::new(self.arena.space.load(Ordering::SeqCst))
    }

    async fn space_changed(&self, mark: DmaSpaceMark) {
        poll_fn(|context| {
            let changed = || self.arena.space.load(Ordering::SeqCst) > mark.get();
            if changed() {
                return Poll::Ready(());
            }
            self.arena
                .space_waiters
                .lock()
                .push(context.waker().clone());
            // Tested again once parked: a drop between the two tests
            // found no waiter to wake.
            if changed() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }

    fn short_of_space(&self) -> bool {
        false
    }

    fn space_mark(&self) -> DmaSpaceMark {
        DmaSpaceMark::new(self.arena.space.load(Ordering::SeqCst))
    }

    fn device_range(&self, bytes: &[u8]) -> Result<DeviceAddress, DmaError> {
        if self.reaches(bytes) {
            Ok(DeviceAddress::new(bytes.as_ptr() as u64))
        } else {
            Err(DmaError::Unreachable {
                address: bytes.as_ptr() as usize,
                bytes: bytes.len(),
            })
        }
    }

    fn map_foreign(
        &self,
        range: helios_hal::iommu::PhysicalRange,
        _access: DmaAccess,
    ) -> Result<Self::ForeignMapping, DmaError> {
        Ok(DeviceAddress::new(range.start))
    }

    fn physical_address(&self, bytes: &[u8]) -> Result<u64, DmaError> {
        Ok(bytes.as_ptr() as usize as u64)
    }

    fn addressing(&self) -> DmaAddressing {
        DmaAddressing::Physical
    }
}

impl DmaBuffer for ConfinedDmaBuffer {
    fn device_address(&self) -> DeviceAddress {
        DeviceAddress::new(self.ptr.as_ptr() as u64)
    }

    fn as_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    fn len(&self) -> usize {
        self.len
    }
}

impl ConfinedDmaBuffer {
    /// The buffer as memory a caller can hand a driver.
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: the buffer owns `len` bytes of the pool's arena and
        // nothing else names them.
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

/// A fake transport behind a [`ConfinedDmaPool`].
pub(crate) type ConfinedTransport = FakeTransport<ConfinedDmaPool>;

impl FakeTransport<ConfinedDmaPool> {
    /// A transport whose device reaches only what its own pool handed
    /// out.
    pub(crate) fn confined(config: FakeTransportConfig) -> Self {
        Self::with_dma(config, ConfinedDmaPool::new(CONFINED_ARENA_BYTES))
    }

    /// The pool, for the test's own caller buffers.
    pub(crate) fn pool(&self) -> &ConfinedDmaPool {
        self.bus().dma()
    }
}

impl DmaBuffer for WindowDmaBuffer {
    fn device_address(&self) -> DeviceAddress {
        self.device_address
    }

    fn as_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    fn len(&self) -> usize {
        self.len
    }
}

impl WindowDmaBuffer {
    /// The buffer as guest memory a driver can be handed.
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: the buffer owns `len` bytes of the pool's arena and
        // nothing else names them.
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl AsRef<[u8]> for ConfinedDmaBuffer {
    fn as_ref(&self) -> &[u8] {
        // SAFETY: the buffer owns `len` bytes of the pool's arena and
        // nothing else names them.
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl AsMut<[u8]> for ConfinedDmaBuffer {
    fn as_mut(&mut self) -> &mut [u8] {
        self.as_mut_slice()
    }
}

impl AsRef<[u8]> for WindowDmaBuffer {
    fn as_ref(&self) -> &[u8] {
        // SAFETY: the buffer owns `len` bytes of the pool's arena and
        // nothing else names them.
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl AsMut<[u8]> for WindowDmaBuffer {
    fn as_mut(&mut self) -> &mut [u8] {
        self.as_mut_slice()
    }
}

/// One call a [`RecordingTags`] received, with the address the caller named.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TagOp {
    Assign {
        addr: usize,
        len: usize,
        avoid: TagSet,
    },
    Store {
        addr: usize,
        len: usize,
        tag: Tag,
    },
}

std::thread_local! {
    /// The calling test thread's record: each test, and so each pool under
    /// it, runs on a thread of its own.
    static TAG_OPS: RefCell<Vec<TagOp>> = const { RefCell::new(Vec::new()) };
}

/// Allocation tags that record every `assign` and `store` and touch no
/// memory. A pointer it tags carries [`RecordingTags::ASSIGNED`] in its top
/// byte, so a host CPU would fault on one: only tests that never dereference
/// a pointer a pool tagged with it may use it. `CHECKING` is what
/// [`AllocationTags::checking`] answers.
pub(crate) struct RecordingTags<const CHECKING: bool>;

impl<const CHECKING: bool> RecordingTags<CHECKING> {
    /// The tag `assign` picks.
    pub(crate) const ASSIGNED: Tag = Tag::new(0x5);

    /// Every call this thread made since the last `take`, in order.
    pub(crate) fn take() -> Vec<TagOp> {
        TAG_OPS.with(|ops| core::mem::take(&mut *ops.borrow_mut()))
    }

    fn record(op: TagOp) {
        TAG_OPS.with(|ops| ops.borrow_mut().push(op));
    }
}

impl<const CHECKING: bool> AllocationTags for RecordingTags<CHECKING> {
    const GRANULE_BYTES: usize = 16;

    fn checking() -> bool {
        CHECKING
    }

    unsafe fn assign(range: NonNull<[u8]>, avoid: TagSet) -> Tag {
        Self::record(TagOp::Assign {
            addr: range.cast::<u8>().as_ptr() as usize,
            len: range.len(),
            avoid,
        });
        if CHECKING {
            Self::ASSIGNED
        } else {
            Tag::UNCHECKED
        }
    }

    unsafe fn store(range: NonNull<[u8]>, tag: Tag) {
        Self::record(TagOp::Store {
            addr: range.cast::<u8>().as_ptr() as usize,
            len: range.len(),
            tag,
        });
    }

    fn apply(addr: usize, tag: Tag) -> usize {
        Self::strip(addr) | usize::from(tag.raw()) << (usize::BITS - 8)
    }

    fn strip(addr: usize) -> usize {
        addr & (usize::MAX >> 8)
    }
}
