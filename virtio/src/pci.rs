//! Modern virtio-over-PCI transport (virtio 1.0+).
//!
//! The transport locates the virtio structures through the PCI vendor
//! capability list (`VIRTIO_PCI_CAP_COMMON_CFG`, `..._NOTIFY_CFG`,
//! `..._ISR_CFG`, `..._DEVICE_CFG`), maps the BAR windows they point at
//! through a backend-provided [`PciMmioMapper`], and drives the common
//! configuration structure. Legacy (pre-1.0) virtio-pci is deliberately
//! unsupported: a function that exposes no modern capabilities is
//! rejected instead of being driven through the legacy I/O port layout.
//!
//! Concurrency contract: discovery, BAR mapping and queue programming
//! (`queue_max_size`, `set_queue`) run once during single-processor
//! bring-up. Only `notify_queue`, `ack_interrupt` and the config-space
//! reads are used afterwards, and those touch either per-queue notify
//! addresses or read-to-clear registers, so they need no lock.

use core::ptr::NonNull;
use core::sync::atomic::{AtomicU16, Ordering};

use arrayvec::ArrayVec;
use helios_hal::fs::{BlockBuffer, BlockDeviceRights};
use helios_hal::io::{IoError, IoResult};
use helios_hal::iommu::PhysicalRange;
use helios_hal::mmio;
use pci_types::{Bar, CommandRegister, ConfigRegionAccess, EndpointHeader, PciAddress, PciHeader};

use crate::balloon::VirtioBalloonDevice;
use crate::block::{QueueAffinity, VirtioBlockDevice, VirtioBlockResource};
use helios_hal::dma::DmaMemory;

use crate::bus::DeviceBus;
use crate::console::VirtioConsoleDevice;
use crate::gpu::{VirtioGpuDevice, report_gpu_online};
use crate::iommu::VirtioIommuDevice;
use crate::net::{QueuePairBudget, VirtioNetDevice};
use crate::p9::Virtio9pDevice;
use crate::rng::VirtioRngDevice;
use crate::transport::{DeviceStatus, DeviceType, InterruptStatus, VirtioTransport};

/// PCI vendor id shared by every virtio function.
pub const VIRTIO_PCI_VENDOR_ID: u16 = 0x1af4;

/// Modern functions use device id `0x1040 + virtio device type`.
const MODERN_DEVICE_ID_BASE: u16 = 0x1040;
const MODERN_DEVICE_ID_END: u16 = 0x107f;
/// Transitional functions keep their legacy device id and carry the
/// virtio device type in the PCI subsystem device id instead.
const TRANSITIONAL_DEVICE_ID_BASE: u16 = 0x1000;
const TRANSITIONAL_DEVICE_ID_END: u16 = 0x103f;

const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;
/// `VIRTIO_PCI_CAP_SHARED_MEMORY_CFG`: a window of the device's own
/// memory placed in the guest's physical address space (virtio 1.2
/// §4.1.4.7). virtio-gpu publishes its host-visible blob aperture here.
const VIRTIO_PCI_CAP_SHARED_MEMORY_CFG: u8 = 8;

/// Shared-memory regions one function may publish.
///
/// virtio-gpu publishes one (the host-visible aperture) and the
/// specification's other users publish one or two; four is what keeps
/// the table a value on the bring-up stack rather than an allocation
/// whose size a device chooses.
const MAX_SHARED_MEMORY_REGIONS: usize = 4;

/// Standard PCI Type 0 configuration header ends at `0x40`; capabilities
/// occupy dword-aligned offsets in `0x40..0x100` (PCI Local Bus Spec §6.7).
const PCI_CAP_OFFSET_MIN: u16 = 0x40;
const PCI_CONFIG_SPACE_BYTES: u16 = 0x100;
const PCI_CAP_PTR_ALIGN_MASK: u8 = !0x03;
const PCI_CAP_ID_VENDOR: u8 = 0x09;
const PCI_STATUS_CAPABILITIES_LIST: u16 = 1 << 4;
const PCI_REG_STATUS_COMMAND: u16 = 0x04;
const PCI_REG_CAPABILITY_POINTER: u16 = 0x34;
/// Maximum number of 4-byte-aligned capabilities that fit in `0x40..0x100`.
const MAX_PCI_CAPABILITIES: usize = ((PCI_CONFIG_SPACE_BYTES - PCI_CAP_OFFSET_MIN) / 4) as usize;

/// `struct virtio_pci_cap` field offsets, read as aligned dwords.
const CAP_TYPE_WORD: u16 = 0x00;
const CAP_BAR_WORD: u16 = 0x04;
const CAP_OFFSET_WORD: u16 = 0x08;
const CAP_LENGTH_WORD: u16 = 0x0c;
const CAP_NOTIFY_MULTIPLIER_WORD: u16 = 0x10;
/// `struct virtio_pci_cap64`: the high halves of a shared-memory
/// region's offset and length, which is what makes it a 64-bit window
/// rather than the 32-bit one every other capability describes.
const CAP_OFFSET_HIGH_WORD: u16 = 0x10;
const CAP_LENGTH_HIGH_WORD: u16 = 0x14;

/// `struct virtio_pci_common_cfg` field offsets.
const COMMON_DEVICE_FEATURE_SELECT: usize = 0x00;
const COMMON_DEVICE_FEATURE: usize = 0x04;
const COMMON_DRIVER_FEATURE_SELECT: usize = 0x08;
const COMMON_DRIVER_FEATURE: usize = 0x0c;
const COMMON_CONFIG_MSIX_VECTOR: usize = 0x10;
/// `num_queues` in the modern common configuration: the number of
/// virtqueues this function presents.
const COMMON_NUM_QUEUES: usize = 0x12;
const COMMON_DEVICE_STATUS: usize = 0x14;
/// `config_generation` (virtio 1.2 §4.1.4.3): updated whenever any
/// device-specific configuration field changes.
const COMMON_CONFIG_GENERATION: usize = 0x15;
const COMMON_QUEUE_SELECT: usize = 0x16;
const COMMON_QUEUE_SIZE: usize = 0x18;
const COMMON_QUEUE_MSIX_VECTOR: usize = 0x1a;
const COMMON_QUEUE_ENABLE: usize = 0x1c;
const COMMON_QUEUE_NOTIFY_OFF: usize = 0x1e;
const COMMON_QUEUE_DESC: usize = 0x20;
const COMMON_QUEUE_DRIVER: usize = 0x28;
const COMMON_QUEUE_DEVICE: usize = 0x30;
const COMMON_CFG_BYTES: usize = 0x38;
/// `queue_reset` of `struct virtio_pci_modern_common_cfg`, the two-byte
/// field virtio 1.2 appended after `queue_notify_data` for
/// VIRTIO_F_RING_RESET.
const COMMON_QUEUE_RESET: usize = 0x3a;
/// Bytes a common configuration window needs before `queue_reset` may be
/// touched at all.
const COMMON_CFG_RESET_BYTES: usize = COMMON_QUEUE_RESET + 2;

/// `VIRTIO_MSI_NO_VECTOR`: no MSI-X vector is bound to the structure.
const MSI_NO_VECTOR: u16 = 0xffff;

/// How a function's MSI-X table entries are shared out among its
/// structures.
///
/// A function whose queues all raise the same message needs only one
/// entry; a function whose queues are drained by different processors
/// wants one entry each, so a queue's completions are delivered to the
/// processor that will do the work rather than to whichever one happens
/// to own the function's single vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsixBinding {
    /// Table entry the configuration-change notification uses.
    config: u16,
    /// Table entry the first group of queues uses; group `i` uses
    /// `queues + i`.
    queues: u16,
    /// Queue groups covered by an entry of their own. A group past this
    /// shares the last one, which keeps a device with more queues than
    /// the backend has vectors working rather than leaving its tail
    /// silent.
    queue_entries: u16,
    /// Consecutive virtqueues that share one entry.
    ///
    /// A device whose queues are independent puts one queue in each
    /// group. virtio-net does not: a receive queue and a transmit queue
    /// form a pair drained by one processor, they sit at `2 * pair` and
    /// `2 * pair + 1`, and both halves have to raise the message that
    /// processor takes. Grouping them is what makes a per-queue binding
    /// mean "per queue pair" for that device — mapping each virtqueue to
    /// an entry of its own instead puts a pair's transmit completions on
    /// a different processor's vector than its receive completions.
    queues_per_entry: u16,
}

impl MsixBinding {
    /// Every structure of the function raises the same message.
    pub const fn shared(entry: u16) -> Self {
        Self {
            config: entry,
            queues: entry,
            queue_entries: 1,
            queues_per_entry: 1,
        }
    }

    /// Queue `i` raises the message at `queues + i`, and a
    /// configuration change raises `config`.
    pub const fn per_queue(config: u16, queues: u16, queue_entries: u16) -> Self {
        Self::per_queue_group(config, queues, queue_entries, 1)
    }

    /// Queue pair `p` — virtqueues `2 * p` and `2 * p + 1` — raises the
    /// message at `queues + p`, and a configuration change raises
    /// `config`.
    ///
    /// This is the virtio-net layout: the receive and transmit halves of
    /// a pair are drained by one processor, so they share that
    /// processor's message.
    pub const fn per_queue_pair(config: u16, queues: u16, queue_entries: u16) -> Self {
        Self::per_queue_group(config, queues, queue_entries, 2)
    }

    const fn per_queue_group(
        config: u16,
        queues: u16,
        queue_entries: u16,
        queues_per_entry: u16,
    ) -> Self {
        assert!(
            queue_entries != 0,
            "a per-queue MSI-X binding needs at least one queue entry"
        );
        assert!(
            queues_per_entry != 0,
            "a per-queue MSI-X binding needs at least one queue per entry"
        );
        Self {
            config,
            queues,
            queue_entries,
            queues_per_entry,
        }
    }

    /// The table entry a queue's notifications are delivered through.
    const fn vector_for_queue(self, index: u16) -> u16 {
        let group = index / self.queues_per_entry;
        if group < self.queue_entries {
            self.queues + group
        } else {
            self.queues + self.queue_entries - 1
        }
    }
}

/// Static capacity for the per-queue notification offsets. virtio-net
/// tops out at 16 queue pairs plus a control queue, so 64 covers every
/// device this kernel drives with room to spare.
const MAX_VIRTQUEUES: usize = 64;

/// Backend hook that turns a PCI BAR region into a CPU-visible MMIO
/// pointer.
///
/// This mirrors the role [`crate::bus::DeviceBus`] plays for the MMIO
/// transport: the virtio crate owns the register layout, the backend
/// owns address translation and page-table setup for the window.
///
/// Concurrency contract: called only from device construction on the
/// bootstrap processor, so implementations may take address-space locks.
pub trait PciMmioMapper {
    /// Maps `bytes` starting at the CPU-side address of `bar_address`,
    /// returning a pointer valid for the lifetime of the kernel.
    fn map_region(&self, bar_address: u64, bytes: usize) -> IoResult<NonNull<u8>>;
}

/// A mapped MMIO window inside a virtio-PCI BAR.
struct BarWindow {
    base: NonNull<u8>,
    len: usize,
}

impl BarWindow {
    fn byte_ptr(&self, offset: usize, width: usize) -> *mut u8 {
        let end = offset
            .checked_add(width)
            .unwrap_or_else(|| panic!("virtio-pci window offset {offset:#x} overflowed"));
        assert!(
            end <= self.len,
            "virtio-pci window access at {offset:#x}+{width} exceeds the mapped length {:#x}",
            self.len
        );
        assert!(
            offset.is_multiple_of(width),
            "virtio-pci window access at {offset:#x} is not {width}-byte aligned"
        );
        // SAFETY: `self.base..self.base + self.len` is a valid mapped BAR
        // window from `PciMmioMapper::map_region`, and the check above ensures
        // `offset + width <= self.len`.
        unsafe { self.base.as_ptr().add(offset) }
    }

    fn read_u8(&self, offset: usize) -> u8 {
        // SAFETY: `byte_ptr` bounds-checks `offset` within the mapped BAR window.
        unsafe { mmio::read_u8(self.byte_ptr(offset, 1)) }
    }

    fn read_u16(&self, offset: usize) -> u16 {
        // SAFETY: `byte_ptr` bounds- and alignment-checks `offset` within the
        // mapped BAR window.
        unsafe { mmio::read_u16(self.byte_ptr(offset, 2).cast::<u16>()) }
    }

    fn read_u32(&self, offset: usize) -> u32 {
        // SAFETY: `byte_ptr` bounds- and alignment-checks `offset` within the
        // mapped BAR window.
        unsafe { mmio::read_u32(self.byte_ptr(offset, 4).cast::<u32>()) }
    }

    fn write_u8(&self, offset: usize, value: u8) {
        // SAFETY: `byte_ptr` bounds-checks `offset` within the mapped BAR window.
        unsafe { mmio::write_u8(self.byte_ptr(offset, 1), value) }
    }

    fn write_u16(&self, offset: usize, value: u16) {
        // SAFETY: `byte_ptr` bounds- and alignment-checks `offset` within the
        // mapped BAR window.
        unsafe { mmio::write_u16(self.byte_ptr(offset, 2).cast::<u16>(), value) }
    }

    fn write_u32(&self, offset: usize, value: u32) {
        // SAFETY: `byte_ptr` bounds- and alignment-checks `offset` within the
        // mapped BAR window.
        unsafe { mmio::write_u32(self.byte_ptr(offset, 4).cast::<u32>(), value) }
    }

    /// Writes a 64-bit common-configuration field as the two 32-bit
    /// halves the virtio specification allows, low half first.
    fn write_u64_halves(&self, offset: usize, value: u64) {
        self.write_u32(offset, value as u32);
        self.write_u32(offset + 4, (value >> 32) as u32);
    }
}

// SAFETY: `BarWindow` owns a kernel-lifetime MMIO window pointer from
// `PciMmioMapper::map_region` with no thread-local state.
unsafe impl Send for BarWindow {}
// SAFETY: `BarWindow` performs MMIO accesses coordinated by the transport's
// bring-up and runtime concurrency contract.
unsafe impl Sync for BarWindow {}

/// Device-side view a virtio driver gets from a PCI function: the
/// device-specific configuration window plus the DMA pool.
pub struct VirtioPciBus<P: DmaMemory> {
    device_config: Option<BarWindow>,
    dma: P,
}

impl<P: DmaMemory> VirtioPciBus<P> {
    fn config(&self) -> &BarWindow {
        self.device_config.as_ref().unwrap_or_else(|| {
            panic!("virtio-pci function exposes no device configuration capability")
        })
    }
}

impl<P: DmaMemory> DeviceBus for VirtioPciBus<P> {
    type DmaPool = P;

    fn read_u8(&self, offset: usize) -> u8 {
        self.config().read_u8(offset)
    }

    fn read_u16(&self, offset: usize) -> u16 {
        self.config().read_u16(offset)
    }

    fn read_u32(&self, offset: usize) -> u32 {
        self.config().read_u32(offset)
    }

    fn write_u8(&self, offset: usize, value: u8) {
        self.config().write_u8(offset, value);
    }

    fn write_u32(&self, offset: usize, value: u32) {
        self.config().write_u32(offset, value);
    }

    fn dma(&self) -> &Self::DmaPool {
        &self.dma
    }
}

/// Modern virtio-PCI transport over one PCI function.
pub struct VirtioPciTransport<P: DmaMemory> {
    bus: VirtioPciBus<P>,
    common: BarWindow,
    notify: BarWindow,
    isr: BarWindow,
    notify_off_multiplier: u32,
    device_type: DeviceType,
    msix: Option<MsixBinding>,
    queue_notify_offsets: [AtomicU16; MAX_VIRTQUEUES],
    /// The device's own memory windows, resolved to physical spans at
    /// bring-up. Empty on every function that publishes none, which is
    /// every virtio device but a rendering GPU.
    shared_memory: SharedMemoryRegions,
}

/// The virtio device type a PCI function implements, or `None` when the
/// function is not a virtio device.
pub fn virtio_pci_device_type<A: ConfigRegionAccess>(
    access: &A,
    address: PciAddress,
) -> Option<DeviceType> {
    let header = PciHeader::new(address);
    let (vendor_id, device_id) = header.id(access);
    if vendor_id != VIRTIO_PCI_VENDOR_ID {
        return None;
    }
    let endpoint = EndpointHeader::from_header(header, access)?;
    let (subsystem_id, _) = endpoint.subsystem(access);
    device_type_from_ids(device_id, subsystem_id)
}

fn device_type_from_ids(device_id: u16, subsystem_id: u16) -> Option<DeviceType> {
    let raw = match device_id {
        MODERN_DEVICE_ID_BASE..=MODERN_DEVICE_ID_END => device_id - MODERN_DEVICE_ID_BASE,
        TRANSITIONAL_DEVICE_ID_BASE..=TRANSITIONAL_DEVICE_ID_END => subsystem_id,
        _ => return None,
    };
    DeviceType::from_id(u32::from(raw))
}

/// One virtio structure capability parsed out of the PCI capability list.
#[derive(Clone, Copy)]
struct VirtioCapability {
    bar: u8,
    offset: u32,
    length: u32,
}

/// One shared-memory region a function publishes, as its capability
/// describes it: which BAR carries it, where in that BAR it starts and
/// how long it is, both 64-bit.
#[derive(Clone, Copy)]
struct SharedMemoryCapability {
    id: u8,
    bar: u8,
    offset: u64,
    length: u64,
}

/// Every shared-memory region one function publishes, in capability
/// order.
type SharedMemoryRegions = ArrayVec<PublishedSharedMemory, MAX_SHARED_MEMORY_REGIONS>;

/// One shared-memory region resolved to the physical span it occupies.
///
/// Resolved at bring-up, because the BAR it sits in is read through the
/// configuration space and nothing holds that access afterwards.
#[derive(Clone, Copy)]
struct PublishedSharedMemory {
    id: u8,
    physical: PhysicalRange,
}

#[derive(Default)]
struct VirtioCapabilities {
    common: Option<VirtioCapability>,
    notify: Option<VirtioCapability>,
    isr: Option<VirtioCapability>,
    device: Option<VirtioCapability>,
    notify_off_multiplier: Option<u32>,
    shared_memory: ArrayVec<SharedMemoryCapability, MAX_SHARED_MEMORY_REGIONS>,
}

impl<P: DmaMemory> VirtioPciTransport<P> {
    /// Brings up a modern virtio-PCI function.
    ///
    /// `msix_vector` binds the device configuration and every virtqueue
    /// to one MSI-X table entry the backend has already programmed. Pass
    /// `None` to leave the function on its INTx pin.
    pub fn new<A, M>(
        access: &A,
        address: PciAddress,
        mapper: &M,
        dma: P,
        msix: Option<MsixBinding>,
    ) -> IoResult<Self>
    where
        A: ConfigRegionAccess,
        M: PciMmioMapper,
    {
        let header = PciHeader::new(address);
        let (vendor_id, device_id) = header.id(access);
        if vendor_id != VIRTIO_PCI_VENDOR_ID {
            return Err(IoError::Unsupported);
        }
        let mut endpoint =
            EndpointHeader::from_header(header, access).ok_or(IoError::Unsupported)?;
        let (subsystem_id, _) = endpoint.subsystem(access);
        let device_type =
            device_type_from_ids(device_id, subsystem_id).ok_or(IoError::Unsupported)?;

        // BAR sizing writes all-ones probe values, so decode has to be
        // off while the capabilities and BARs are read.
        endpoint.update_command(access, |command| {
            (command | CommandRegister::INTERRUPT_DISABLE)
                & !(CommandRegister::MEMORY_ENABLE | CommandRegister::IO_ENABLE)
        });

        let capabilities = parse_capabilities(access, address)?;
        let common = capabilities
            .common
            .ok_or(IoError::InvalidDeviceConfig(
                "virtio-pci function exposes no common configuration capability",
            ))
            .and_then(|capability| map_capability(access, &endpoint, mapper, capability))?;
        if common.len < COMMON_CFG_BYTES {
            return Err(IoError::InvalidDeviceConfig(
                "virtio-pci common configuration window is shorter than the modern layout",
            ));
        }
        let notify = capabilities
            .notify
            .ok_or(IoError::InvalidDeviceConfig(
                "virtio-pci function exposes no notification capability",
            ))
            .and_then(|capability| map_capability(access, &endpoint, mapper, capability))?;
        let notify_off_multiplier =
            capabilities
                .notify_off_multiplier
                .ok_or(IoError::InvalidDeviceConfig(
                    "virtio-pci notification capability is missing its offset multiplier",
                ))?;
        let isr = capabilities
            .isr
            .ok_or(IoError::InvalidDeviceConfig(
                "virtio-pci function exposes no interrupt status capability",
            ))
            .and_then(|capability| map_capability(access, &endpoint, mapper, capability))?;
        // Device-specific configuration is read through the shared
        // `read_config_u32` contract, so the window has to cover a whole
        // number of dwords even when the device declares a shorter
        // struct (virtio-net stops at `max_virtqueue_pairs`, two bytes
        // into the dword the driver reads it from).
        let device_config = capabilities
            .device
            .map(|capability| VirtioCapability {
                length: capability.length.next_multiple_of(4),
                ..capability
            })
            .map(|capability| map_capability(access, &endpoint, mapper, capability))
            .transpose()?;
        // Resolved while the configuration space is still readable:
        // nothing holds the access afterwards, and the aperture's
        // address is a BAR address plus an offset.
        let shared_memory = resolve_shared_memory(access, &endpoint, &capabilities.shared_memory);

        // Memory decode and bus mastering are both required before the
        // device may read the descriptor rings out of guest memory.
        endpoint.update_command(access, |command| {
            let command =
                command | CommandRegister::MEMORY_ENABLE | CommandRegister::BUS_MASTER_ENABLE;
            if msix.is_some() {
                command | CommandRegister::INTERRUPT_DISABLE
            } else {
                command & !CommandRegister::INTERRUPT_DISABLE
            }
        });

        Ok(Self {
            bus: VirtioPciBus { device_config, dma },
            common,
            notify,
            isr,
            notify_off_multiplier,
            device_type,
            msix,
            queue_notify_offsets: [const { AtomicU16::new(0) }; MAX_VIRTQUEUES],
            shared_memory,
        })
    }

    fn select_queue(&self, index: u16) {
        self.common.write_u16(COMMON_QUEUE_SELECT, index);
    }

    /// Byte offset of `index`'s doorbell inside the notification window.
    fn notify_offset(&self, index: u16) -> usize {
        let notify_off = u64::from(self.notify_slot(index).load(Ordering::Acquire));
        let offset = notify_off * u64::from(self.notify_off_multiplier);
        usize::try_from(offset).unwrap_or_else(|_| {
            panic!("virtio-pci notify offset {offset:#x} does not fit in usize")
        })
    }

    fn notify_slot(&self, index: u16) -> &AtomicU16 {
        self.queue_notify_offsets
            .get(usize::from(index))
            .unwrap_or_else(|| {
                panic!(
                    "virtio-pci queue index {index} exceeds the transport capacity {MAX_VIRTQUEUES}"
                )
            })
    }
}

impl<P: DmaMemory> VirtioTransport for VirtioPciTransport<P> {
    type Bus = VirtioPciBus<P>;

    fn bus(&self) -> &Self::Bus {
        &self.bus
    }

    fn device_type(&self) -> DeviceType {
        self.device_type
    }

    fn reset(&self) {
        self.common.write_u8(COMMON_DEVICE_STATUS, 0);
        // The reset completes when the device reads back status 0. It
        // is a register handshake inside the device model, not a wait
        // on software state, so a spin is the correct primitive here.
        while self.common.read_u8(COMMON_DEVICE_STATUS) != 0 {
            core::hint::spin_loop();
        }
        // A reset clears the MSI-X bindings, so re-publish the
        // configuration-change vector as soon as the device is idle;
        // per-queue vectors follow in `set_queue`.
        self.common.write_u16(
            COMMON_CONFIG_MSIX_VECTOR,
            self.msix.map_or(MSI_NO_VECTOR, |msix| msix.config),
        );
    }

    fn status(&self) -> DeviceStatus {
        DeviceStatus::from_bits_retain(u32::from(self.common.read_u8(COMMON_DEVICE_STATUS)))
    }

    fn set_status(&self, status: DeviceStatus) {
        let bits = u8::try_from(status.bits())
            .unwrap_or_else(|_| panic!("virtio device status {status:?} does not fit in a byte"));
        self.common.write_u8(COMMON_DEVICE_STATUS, bits);
    }

    fn device_features(&self) -> u64 {
        self.common.write_u32(COMMON_DEVICE_FEATURE_SELECT, 0);
        let low = u64::from(self.common.read_u32(COMMON_DEVICE_FEATURE));
        self.common.write_u32(COMMON_DEVICE_FEATURE_SELECT, 1);
        let high = u64::from(self.common.read_u32(COMMON_DEVICE_FEATURE));
        low | (high << 32)
    }

    fn set_driver_features(&self, features: u64) {
        self.common.write_u32(COMMON_DRIVER_FEATURE_SELECT, 0);
        self.common
            .write_u32(COMMON_DRIVER_FEATURE, features as u32);
        self.common.write_u32(COMMON_DRIVER_FEATURE_SELECT, 1);
        self.common
            .write_u32(COMMON_DRIVER_FEATURE, (features >> 32) as u32);
    }

    fn queue_max_size(&self, index: u16) -> u16 {
        self.select_queue(index);
        self.common.read_u16(COMMON_QUEUE_SIZE)
    }

    fn presented_queue_count(&self) -> Option<u16> {
        Some(self.common.read_u16(COMMON_NUM_QUEUES))
    }

    fn set_queue(
        &self,
        index: u16,
        size: u16,
        descriptor_area: u64,
        driver_area: u64,
        device_area: u64,
    ) {
        let slot = self.notify_slot(index);
        self.select_queue(index);
        self.common.write_u16(COMMON_QUEUE_SIZE, size);
        self.common
            .write_u64_halves(COMMON_QUEUE_DESC, descriptor_area);
        self.common
            .write_u64_halves(COMMON_QUEUE_DRIVER, driver_area);
        self.common
            .write_u64_halves(COMMON_QUEUE_DEVICE, device_area);
        let queue_vector = self.msix.map(|msix| msix.vector_for_queue(index));
        self.common.write_u16(
            COMMON_QUEUE_MSIX_VECTOR,
            queue_vector.unwrap_or(MSI_NO_VECTOR),
        );
        if let Some(vector) = queue_vector {
            assert_eq!(
                self.common.read_u16(COMMON_QUEUE_MSIX_VECTOR),
                vector,
                "virtio-pci device rejected MSI-X vector {vector} for queue {index}"
            );
        }
        let notify_off = self.common.read_u16(COMMON_QUEUE_NOTIFY_OFF);
        let notify_offset = u64::from(notify_off) * u64::from(self.notify_off_multiplier);
        let notify_offset = usize::try_from(notify_offset).unwrap_or_else(|_| {
            panic!(
                "virtio-pci queue {index} notify offset {notify_offset:#x} does not fit in usize"
            )
        });
        assert!(
            notify_offset
                .checked_add(core::mem::size_of::<u16>())
                .is_some_and(|end| end <= self.notify.len),
            "virtio-pci queue {index} notify offset {notify_offset:#x} is outside the mapped notify window"
        );
        slot.store(notify_off, Ordering::Release);
        self.common.write_u16(COMMON_QUEUE_ENABLE, 1);
    }

    fn notify_queue(&self, index: u16) {
        self.notify.write_u16(self.notify_offset(index), index);
    }

    fn notify_queue_with_data(&self, index: u16, data: u32) {
        self.notify.write_u32(self.notify_offset(index), data);
    }

    fn supports_queue_reset(&self) -> bool {
        self.common.len >= COMMON_CFG_RESET_BYTES
    }

    fn reset_queue(&self, index: u16) -> IoResult<()> {
        if !self.supports_queue_reset() {
            return Err(IoError::Unsupported);
        }
        self.select_queue(index);
        self.common.write_u16(COMMON_QUEUE_RESET, 1);
        // Both polls are register handshakes inside the device model,
        // not waits on software state, so spinning is the right
        // primitive: the device clears queue_reset once it has dropped
        // the buffers and then reports the queue as disabled.
        while self.common.read_u16(COMMON_QUEUE_RESET) != 0 {
            core::hint::spin_loop();
        }
        while self.common.read_u16(COMMON_QUEUE_ENABLE) != 0 {
            core::hint::spin_loop();
        }
        Ok(())
    }

    fn ack_interrupt(&self) -> InterruptStatus {
        // Under MSI-X, virtio 1.2 §4.1.4.5 leaves the ISR status register
        // unused and delivers interrupts through vectors instead; reading
        // it would pay an unnecessary MMIO VM exit on every interrupt.
        // Under INTx, the ISR byte is read-to-clear and deasserts the pin
        // while reporting the exact cause.
        if self.msix.is_some() {
            return InterruptStatus::indistinguishable();
        }
        InterruptStatus::from_isr(u32::from(self.isr.read_u8(0)))
    }

    fn config_generation(&self) -> u8 {
        self.common.read_u8(COMMON_CONFIG_GENERATION)
    }

    fn read_config_u16(&self, offset: usize) -> u16 {
        self.bus.read_u16(offset)
    }

    fn read_config_u32(&self, offset: usize) -> u32 {
        self.bus.read_u32(offset)
    }

    fn write_config_u32(&self, offset: usize, value: u32) {
        self.bus.write_u32(offset, value);
    }

    fn write_config_u8(&self, offset: usize, value: u8) {
        self.bus.write_u8(offset, value);
    }

    fn read_config_u8(&self, offset: usize) -> u8 {
        self.bus.read_u8(offset)
    }

    /// The window `id` names, out of the table bring-up resolved.
    fn shared_memory_region(&self, id: u8) -> Option<PhysicalRange> {
        self.shared_memory
            .iter()
            .find(|region| region.id == id)
            .map(|region| region.physical)
    }
}

/// Walks a PCI function's capability list with spec-compliant bounds:
/// masks the reserved low two bits of every pointer (PCI Local Bus Spec
/// §6.7), rejects pointers below `0x40`, detects cycles via a 48-slot
/// visited bitset, and rejects vendor capabilities that run past the
/// 256-byte standard configuration space.
fn parse_capabilities<A: ConfigRegionAccess>(
    access: &A,
    address: PciAddress,
) -> IoResult<VirtioCapabilities> {
    // SAFETY: offset `0x04` is the standard PCI command/status dword.
    let status = (unsafe { access.read(address, PCI_REG_STATUS_COMMAND) } >> 16) as u16;
    if status & PCI_STATUS_CAPABILITIES_LIST == 0 {
        return Ok(VirtioCapabilities::default());
    }

    let mut capabilities = VirtioCapabilities::default();
    // SAFETY: offset `0x34` holds the PCI capabilities pointer in its low byte.
    let mut next = (unsafe { access.read(address, PCI_REG_CAPABILITY_POINTER) } as u8)
        & PCI_CAP_PTR_ALIGN_MASK;
    let mut visited: u64 = 0;

    for _ in 0..=MAX_PCI_CAPABILITIES {
        if next == 0 {
            return Ok(capabilities);
        }
        let offset = u16::from(next);
        if offset < PCI_CAP_OFFSET_MIN {
            tracing::error!(
                %address,
                offset = format_args!("{offset:#04x}"),
                "virtio-pci capability pointer targets the standard PCI header"
            );
            return Err(IoError::InvalidDeviceConfig(
                "virtio-pci capability pointer targets the standard PCI header",
            ));
        }
        let slot = u32::from((offset - PCI_CAP_OFFSET_MIN) >> 2);
        let bit = 1_u64 << slot;
        if visited & bit != 0 {
            tracing::error!(
                %address,
                offset = format_args!("{offset:#04x}"),
                "virtio-pci capability list contains a cycle"
            );
            return Err(IoError::InvalidDeviceConfig(
                "virtio-pci capability list contains a cycle",
            ));
        }
        visited |= bit;

        // SAFETY: `offset` is 4-byte aligned in `0x40..=0xfc`.
        let type_word = unsafe { access.read(address, offset + CAP_TYPE_WORD) };
        let cap_id = type_word as u8;
        next = ((type_word >> 8) as u8) & PCI_CAP_PTR_ALIGN_MASK;
        if cap_id != PCI_CAP_ID_VENDOR {
            continue;
        }
        if offset + CAP_LENGTH_WORD + 4 > PCI_CONFIG_SPACE_BYTES {
            tracing::error!(
                %address,
                offset = format_args!("{offset:#04x}"),
                "virtio-pci vendor capability extends past configuration space"
            );
            return Err(IoError::InvalidDeviceConfig(
                "virtio-pci vendor capability extends past configuration space",
            ));
        }
        let cfg_type = (type_word >> 24) as u8;
        // SAFETY: `offset + CAP_BAR_WORD` is dword-aligned and verified
        // to lie within the 256-byte standard configuration space.
        let bar_word = unsafe { access.read(address, offset + CAP_BAR_WORD) };
        let bar = bar_word as u8;
        // SAFETY: `offset + CAP_OFFSET_WORD` is dword-aligned and verified
        // to lie within the 256-byte standard configuration space.
        let cap_offset = unsafe { access.read(address, offset + CAP_OFFSET_WORD) };
        // SAFETY: `offset + CAP_LENGTH_WORD` is dword-aligned and verified
        // to lie within the 256-byte standard configuration space.
        let cap_length = unsafe { access.read(address, offset + CAP_LENGTH_WORD) };
        let region = VirtioCapability {
            bar,
            offset: cap_offset,
            length: cap_length,
        };
        match cfg_type {
            VIRTIO_PCI_CAP_COMMON_CFG => capabilities.common = Some(region),
            VIRTIO_PCI_CAP_NOTIFY_CFG => {
                if offset + CAP_NOTIFY_MULTIPLIER_WORD + 4 > PCI_CONFIG_SPACE_BYTES {
                    tracing::error!(
                        %address,
                        offset = format_args!("{offset:#04x}"),
                        "virtio-pci notification capability extends past configuration space"
                    );
                    return Err(IoError::InvalidDeviceConfig(
                        "virtio-pci notification capability extends past configuration space",
                    ));
                }
                capabilities.notify = Some(region);
                // SAFETY: `cfg_type` is `VIRTIO_PCI_CAP_NOTIFY_CFG` and the
                // bounds check above verified `offset + CAP_NOTIFY_MULTIPLIER_WORD + 4 <= 0x100`.
                let multiplier =
                    unsafe { access.read(address, offset + CAP_NOTIFY_MULTIPLIER_WORD) };
                capabilities.notify_off_multiplier = Some(multiplier);
            }
            VIRTIO_PCI_CAP_ISR_CFG => capabilities.isr = Some(region),
            VIRTIO_PCI_CAP_DEVICE_CFG => capabilities.device = Some(region),
            VIRTIO_PCI_CAP_SHARED_MEMORY_CFG => {
                if offset + CAP_LENGTH_HIGH_WORD + 4 > PCI_CONFIG_SPACE_BYTES {
                    tracing::error!(
                        %address,
                        offset = format_args!("{offset:#04x}"),
                        "virtio-pci shared-memory capability extends past configuration space"
                    );
                    return Err(IoError::InvalidDeviceConfig(
                        "virtio-pci shared-memory capability extends past configuration space",
                    ));
                }
                // `struct virtio_pci_cap64` puts the high halves where
                // the notification capability keeps its multiplier, and
                // the region's own id in the byte after the BAR number.
                // SAFETY: `cfg_type` is `VIRTIO_PCI_CAP_SHARED_MEMORY_CFG` and
                // the bounds check above verified `offset + CAP_LENGTH_HIGH_WORD + 4 <= 0x100`.
                let offset_high = unsafe { access.read(address, offset + CAP_OFFSET_HIGH_WORD) };
                // SAFETY: as above; `CAP_LENGTH_HIGH_WORD` lies within configuration space.
                let length_high = unsafe { access.read(address, offset + CAP_LENGTH_HIGH_WORD) };
                // A function that publishes more windows than the table
                // holds keeps the ones it declared first; the driver
                // then refuses a region it cannot name rather than
                // reading one at the wrong address.
                let _ = capabilities.shared_memory.try_push(SharedMemoryCapability {
                    id: ((bar_word >> 8) & 0xff) as u8,
                    bar,
                    offset: u64::from(region.offset) | (u64::from(offset_high) << 32),
                    length: u64::from(region.length) | (u64::from(length_high) << 32),
                });
            }
            _ => {}
        }
    }

    tracing::error!(%address, "virtio-pci capability list exceeded 48 entries");
    Err(IoError::InvalidDeviceConfig(
        "virtio-pci capability list exceeded maximum length",
    ))
}

/// Resolves every published shared-memory region to the physical span
/// it occupies.
///
/// A region whose BAR the platform left unassigned, or whose window
/// runs past that BAR, is dropped rather than reported: the driver then
/// answers "there is no aperture" and refuses to map, which is the same
/// answer it gives on a device that publishes none at all. Reporting an
/// address the function does not decode would hand a guest a mapping
/// that reads as all ones.
fn resolve_shared_memory<A: ConfigRegionAccess>(
    access: &A,
    endpoint: &EndpointHeader,
    published: &[SharedMemoryCapability],
) -> SharedMemoryRegions {
    let mut regions = SharedMemoryRegions::new();
    for capability in published {
        let Some(bar) = endpoint.bar(capability.bar, access) else {
            continue;
        };
        let (bar_address, bar_size) = match bar {
            Bar::Memory32 { address, size, .. } => (u64::from(address), u64::from(size)),
            Bar::Memory64 { address, size, .. } => (address, size),
            Bar::Io { .. } => continue,
        };
        if bar_address == 0 || capability.length == 0 {
            continue;
        }
        let Some(end) = capability.offset.checked_add(capability.length) else {
            continue;
        };
        if end > bar_size {
            continue;
        }
        let Some(start) = bar_address.checked_add(capability.offset) else {
            continue;
        };
        let _ = regions.try_push(PublishedSharedMemory {
            id: capability.id,
            physical: PhysicalRange::new(start, capability.length),
        });
    }
    regions
}

fn map_capability<A, M>(
    access: &A,
    endpoint: &EndpointHeader,
    mapper: &M,
    capability: VirtioCapability,
) -> IoResult<BarWindow>
where
    A: ConfigRegionAccess,
    M: PciMmioMapper,
{
    let bar = endpoint
        .bar(capability.bar, access)
        .ok_or(IoError::InvalidDeviceConfig(
            "virtio-pci capability points at an unimplemented BAR",
        ))?;
    let (bar_address, bar_size) = match bar {
        Bar::Memory32 { address, size, .. } => (u64::from(address), u64::from(size)),
        Bar::Memory64 { address, size, .. } => (address, size),
        Bar::Io { .. } => {
            return Err(IoError::InvalidDeviceConfig(
                "virtio-pci capability points at an I/O BAR; modern transports are memory mapped",
            ));
        }
    };
    if bar_address == 0 {
        // Helios boots through UEFI firmware that assigns every BAR
        // before handing control over; an unassigned BAR means the
        // platform handed us a device it never enumerated.
        return Err(IoError::InvalidDeviceConfig(
            "virtio-pci BAR was left unassigned by platform firmware",
        ));
    }
    let end = u64::from(capability.offset)
        .checked_add(u64::from(capability.length))
        .ok_or(IoError::InvalidDeviceConfig(
            "virtio-pci capability window overflowed its BAR",
        ))?;
    if end > bar_size {
        return Err(IoError::InvalidDeviceConfig(
            "virtio-pci capability window extends past the end of its BAR",
        ));
    }
    let length = usize::try_from(capability.length).map_err(|_| IoError::OutOfBounds)?;
    if length == 0 {
        return Err(IoError::InvalidDeviceConfig(
            "virtio-pci capability declared a zero-length window",
        ));
    }
    let base = mapper.map_region(bar_address + u64::from(capability.offset), length)?;
    Ok(BarWindow { base, len: length })
}

/// Builds a virtio-net driver on top of a modern virtio-PCI function.
///
/// `pair_budget` caps the queue pairs the device may activate; it is
/// the machine's processor count, because each pair is drained by the
/// one packet pump its processor runs.
pub fn net_from_pci<A, M, P>(
    access: &A,
    address: PciAddress,
    mapper: &M,
    dma: P,
    msix: Option<MsixBinding>,
    pair_budget: QueuePairBudget,
) -> IoResult<VirtioNetDevice<VirtioPciTransport<P>>>
where
    A: ConfigRegionAccess,
    M: PciMmioMapper,
    P: DmaMemory,
{
    let transport = VirtioPciTransport::new(access, address, mapper, dma, msix)?;
    VirtioNetDevice::new(transport, pair_budget)
}

/// Builds a virtio-9p driver on top of a modern virtio-PCI function.
pub fn p9_from_pci<A, M, P>(
    access: &A,
    address: PciAddress,
    mapper: &M,
    dma: P,
    msix: Option<MsixBinding>,
) -> IoResult<Virtio9pDevice<VirtioPciTransport<P>>>
where
    A: ConfigRegionAccess,
    M: PciMmioMapper,
    P: DmaMemory,
{
    let transport = VirtioPciTransport::new(access, address, mapper, dma, msix)?;
    Virtio9pDevice::new(transport)
}

/// Builds a virtio-blk driver on top of a modern virtio-PCI function.
pub fn block_from_pci<A, M, P, C, B>(
    access: &A,
    address: PciAddress,
    mapper: &M,
    dma: P,
    msix: Option<MsixBinding>,
    cpu: C,
    rights: BlockDeviceRights,
) -> IoResult<VirtioBlockResource<VirtioPciTransport<P>, C, B>>
where
    A: ConfigRegionAccess,
    M: PciMmioMapper,
    P: DmaMemory,
    C: QueueAffinity,
    B: BlockBuffer,
{
    let transport = VirtioPciTransport::new(access, address, mapper, dma, msix)?;
    VirtioBlockDevice::new_resource(transport, cpu, rights)
}

/// Builds a virtio-iommu driver on top of a modern virtio-PCI function.
///
/// The translation unit itself is never confined: it publishes its own
/// request and event rings at physical addresses, which is why the pool
/// it is given is the platform's untranslated one.
pub fn iommu_from_pci<A, M, P>(
    access: &A,
    address: PciAddress,
    mapper: &M,
    dma: P,
    msix: Option<MsixBinding>,
) -> IoResult<VirtioIommuDevice<VirtioPciTransport<P>>>
where
    A: ConfigRegionAccess,
    M: PciMmioMapper,
    P: DmaMemory,
{
    let transport = VirtioPciTransport::new(access, address, mapper, dma, msix)?;
    VirtioIommuDevice::new(transport)
}

/// Builds a virtio-console driver on top of a modern virtio-PCI function.
pub fn console_from_pci<A, M, P>(
    access: &A,
    address: PciAddress,
    mapper: &M,
    dma: P,
    msix: Option<MsixBinding>,
) -> IoResult<VirtioConsoleDevice<VirtioPciTransport<P>>>
where
    A: ConfigRegionAccess,
    M: PciMmioMapper,
    P: DmaMemory,
{
    let transport = VirtioPciTransport::new(access, address, mapper, dma, msix)?;
    VirtioConsoleDevice::new(transport)
}

/// Builds a virtio-entropy driver on top of a modern virtio-PCI function.
pub fn rng_from_pci<A, M, P>(
    access: &A,
    address: PciAddress,
    mapper: &M,
    dma: P,
    msix: Option<MsixBinding>,
) -> IoResult<VirtioRngDevice<VirtioPciTransport<P>>>
where
    A: ConfigRegionAccess,
    M: PciMmioMapper,
    P: DmaMemory,
{
    let transport = VirtioPciTransport::new(access, address, mapper, dma, msix)?;
    VirtioRngDevice::new(transport)
}

/// Builds a virtio-balloon driver on top of a modern virtio-PCI function.
pub fn balloon_from_pci<A, M, P>(
    access: &A,
    address: PciAddress,
    mapper: &M,
    dma: P,
    msix: Option<MsixBinding>,
) -> IoResult<VirtioBalloonDevice<VirtioPciTransport<P>>>
where
    A: ConfigRegionAccess,
    M: PciMmioMapper,
    P: DmaMemory,
{
    let transport = VirtioPciTransport::new(access, address, mapper, dma, msix)?;
    VirtioBalloonDevice::new(transport)
}

/// Builds a virtio-gpu driver on top of a modern virtio-PCI function.
///
/// The display topology is read here, on the bring-up path, so that the
/// line naming the device also names what it presents.
pub fn gpu_from_pci<A, M, P>(
    access: &A,
    address: PciAddress,
    mapper: &M,
    dma: P,
    msix: Option<MsixBinding>,
) -> IoResult<VirtioGpuDevice<VirtioPciTransport<P>>>
where
    A: ConfigRegionAccess,
    M: PciMmioMapper,
    P: DmaMemory,
{
    let transport = VirtioPciTransport::new(access, address, mapper, dma, msix)?;
    let device = VirtioGpuDevice::new(transport)?;
    report_gpu_online(&device, "pci")?;
    Ok(device)
}

/// Builds a virtio-input driver on top of a modern virtio-PCI function.
///
/// The device is asked what it is here, on the bring-up path, so that
/// the line naming it also names what it reports.
pub fn input_from_pci<A, M, P>(
    access: &A,
    address: PciAddress,
    mapper: &M,
    dma: P,
    msix: Option<MsixBinding>,
) -> IoResult<crate::input::VirtioInputDevice<VirtioPciTransport<P>>>
where
    A: ConfigRegionAccess,
    M: PciMmioMapper,
    P: DmaMemory,
{
    let transport = VirtioPciTransport::new(access, address, mapper, dma, msix)?;
    let device = crate::input::VirtioInputDevice::new(transport)?;
    crate::input::report_input_online(&device, "pci");
    Ok(device)
}

/// Builds a virtio-snd driver on top of a modern virtio-PCI function.
///
/// The device is asked what it is here, on the bring-up path, so that
/// the line naming it also names what it can play.
pub fn snd_from_pci<A, M, P>(
    access: &A,
    address: PciAddress,
    mapper: &M,
    dma: P,
    msix: Option<MsixBinding>,
) -> IoResult<crate::snd::VirtioSndDevice<VirtioPciTransport<P>>>
where
    A: ConfigRegionAccess,
    M: PciMmioMapper,
    P: DmaMemory,
{
    let transport = VirtioPciTransport::new(access, address, mapper, dma, msix)?;
    let device = crate::snd::VirtioSndDevice::new(transport)?;
    crate::snd::report_snd_online(&device, "pci");
    Ok(device)
}

/// Builds a virtio-vsock driver on top of a modern virtio-PCI function.
pub fn vsock_from_pci<A, M, P>(
    access: &A,
    address: PciAddress,
    mapper: &M,
    dma: P,
    msix: Option<MsixBinding>,
) -> IoResult<crate::vsock::VirtioVsockDevice<VirtioPciTransport<P>>>
where
    A: ConfigRegionAccess,
    M: PciMmioMapper,
    P: DmaMemory,
{
    let transport = VirtioPciTransport::new(access, address, mapper, dma, msix)?;
    crate::vsock::VirtioVsockDevice::new(transport)
}

/// Static transport dispatch over either VirtIO MMIO or VirtIO PCI.
///
/// Backends that drive both MMIO virtio devices (default non-IOMMU boots)
/// and PCI virtio devices (boots behind `virtio-iommu-pci`) select a single
/// concrete transport type without dynamic dispatch.
pub enum VirtioBusTransport<P: DmaMemory> {
    Mmio(crate::transport::VirtioMmioTransport<crate::bus::MmioBus<P>>),
    Pci(alloc::boxed::Box<VirtioPciTransport<P>>),
}

impl<P: DmaMemory> VirtioBusTransport<P> {
    /// Builds an MMIO transport over a permanently mapped register block.
    ///
    /// # Safety
    ///
    /// `header..header + mmio_size` must refer to a valid, permanently mapped
    /// VirtIO MMIO register block, and no other code may violate the
    /// transport's register access invariants while the returned transport is
    /// alive.
    pub unsafe fn mmio(header: NonNull<u8>, mmio_size: usize, dma: P) -> IoResult<Self> {
        // SAFETY: the caller guarantees `header..header + mmio_size` is a
        // valid, permanently mapped VirtIO MMIO register block.
        let bus = unsafe { crate::bus::MmioBus::new(header, mmio_size, dma) }?;
        let transport = crate::transport::VirtioMmioTransport::new(bus)?;
        Ok(Self::Mmio(transport))
    }

    /// Builds a modern VirtIO PCI transport for `address`.
    pub fn pci<A, M>(
        access: &A,
        address: PciAddress,
        mapper: &M,
        dma: P,
        msix: Option<MsixBinding>,
    ) -> IoResult<Self>
    where
        A: ConfigRegionAccess,
        M: PciMmioMapper,
    {
        Ok(Self::Pci(alloc::boxed::Box::new(VirtioPciTransport::new(
            access, address, mapper, dma, msix,
        )?)))
    }

    /// Human-readable transport label (`"mmio"` or `"pci"`).
    pub const fn transport_name(&self) -> &'static str {
        match self {
            Self::Mmio(_) => "mmio",
            Self::Pci(_) => "pci",
        }
    }
}

impl<P: DmaMemory> DeviceBus for VirtioBusTransport<P> {
    type DmaPool = P;

    fn read_u8(&self, offset: usize) -> u8 {
        match self {
            Self::Mmio(transport) => transport.bus().read_u8(offset),
            Self::Pci(transport) => transport.bus().read_u8(offset),
        }
    }

    fn read_u16(&self, offset: usize) -> u16 {
        match self {
            Self::Mmio(transport) => transport.bus().read_u16(offset),
            Self::Pci(transport) => transport.bus().read_u16(offset),
        }
    }

    fn read_u32(&self, offset: usize) -> u32 {
        match self {
            Self::Mmio(transport) => transport.bus().read_u32(offset),
            Self::Pci(transport) => transport.bus().read_u32(offset),
        }
    }

    fn write_u8(&self, offset: usize, value: u8) {
        match self {
            Self::Mmio(transport) => transport.bus().write_u8(offset, value),
            Self::Pci(transport) => transport.bus().write_u8(offset, value),
        }
    }

    fn write_u32(&self, offset: usize, value: u32) {
        match self {
            Self::Mmio(transport) => transport.bus().write_u32(offset, value),
            Self::Pci(transport) => transport.bus().write_u32(offset, value),
        }
    }

    fn dma(&self) -> &Self::DmaPool {
        match self {
            Self::Mmio(transport) => transport.bus().dma(),
            Self::Pci(transport) => transport.bus().dma(),
        }
    }
}

impl<P: DmaMemory> VirtioTransport for VirtioBusTransport<P> {
    type Bus = Self;

    fn bus(&self) -> &Self::Bus {
        self
    }

    fn device_type(&self) -> DeviceType {
        match self {
            Self::Mmio(transport) => transport.device_type(),
            Self::Pci(transport) => transport.device_type(),
        }
    }

    fn reset(&self) {
        match self {
            Self::Mmio(transport) => transport.reset(),
            Self::Pci(transport) => transport.reset(),
        }
    }

    fn status(&self) -> DeviceStatus {
        match self {
            Self::Mmio(transport) => transport.status(),
            Self::Pci(transport) => transport.status(),
        }
    }

    fn set_status(&self, status: DeviceStatus) {
        match self {
            Self::Mmio(transport) => transport.set_status(status),
            Self::Pci(transport) => transport.set_status(status),
        }
    }

    fn device_features(&self) -> u64 {
        match self {
            Self::Mmio(transport) => transport.device_features(),
            Self::Pci(transport) => transport.device_features(),
        }
    }

    fn set_driver_features(&self, features: u64) {
        match self {
            Self::Mmio(transport) => transport.set_driver_features(features),
            Self::Pci(transport) => transport.set_driver_features(features),
        }
    }

    fn queue_max_size(&self, index: u16) -> u16 {
        match self {
            Self::Mmio(transport) => transport.queue_max_size(index),
            Self::Pci(transport) => transport.queue_max_size(index),
        }
    }

    fn presented_queue_count(&self) -> Option<u16> {
        match self {
            Self::Mmio(transport) => transport.presented_queue_count(),
            Self::Pci(transport) => transport.presented_queue_count(),
        }
    }

    fn set_queue(
        &self,
        index: u16,
        size: u16,
        descriptor_area: u64,
        driver_area: u64,
        device_area: u64,
    ) {
        match self {
            Self::Mmio(transport) => {
                transport.set_queue(index, size, descriptor_area, driver_area, device_area);
            }
            Self::Pci(transport) => {
                transport.set_queue(index, size, descriptor_area, driver_area, device_area);
            }
        }
    }

    fn notify_queue(&self, index: u16) {
        match self {
            Self::Mmio(transport) => transport.notify_queue(index),
            Self::Pci(transport) => transport.notify_queue(index),
        }
    }

    fn notify_queue_with_data(&self, index: u16, data: u32) {
        match self {
            Self::Mmio(transport) => transport.notify_queue_with_data(index, data),
            Self::Pci(transport) => transport.notify_queue_with_data(index, data),
        }
    }

    fn supports_queue_reset(&self) -> bool {
        match self {
            Self::Mmio(transport) => transport.supports_queue_reset(),
            Self::Pci(transport) => transport.supports_queue_reset(),
        }
    }

    fn reset_queue(&self, index: u16) -> IoResult<()> {
        match self {
            Self::Mmio(transport) => transport.reset_queue(index),
            Self::Pci(transport) => transport.reset_queue(index),
        }
    }

    fn ack_interrupt(&self) -> InterruptStatus {
        match self {
            Self::Mmio(transport) => transport.ack_interrupt(),
            Self::Pci(transport) => transport.ack_interrupt(),
        }
    }

    fn config_generation(&self) -> u8 {
        match self {
            Self::Mmio(transport) => transport.config_generation(),
            Self::Pci(transport) => transport.config_generation(),
        }
    }

    fn read_config_u16(&self, offset: usize) -> u16 {
        match self {
            Self::Mmio(transport) => transport.read_config_u16(offset),
            Self::Pci(transport) => transport.read_config_u16(offset),
        }
    }

    fn read_config_u32(&self, offset: usize) -> u32 {
        match self {
            Self::Mmio(transport) => transport.read_config_u32(offset),
            Self::Pci(transport) => transport.read_config_u32(offset),
        }
    }

    fn write_config_u32(&self, offset: usize, value: u32) {
        match self {
            Self::Mmio(transport) => transport.write_config_u32(offset, value),
            Self::Pci(transport) => transport.write_config_u32(offset, value),
        }
    }

    fn write_config_u8(&self, offset: usize, value: u8) {
        match self {
            Self::Mmio(transport) => transport.write_config_u8(offset, value),
            Self::Pci(transport) => transport.write_config_u8(offset, value),
        }
    }

    fn read_config_u8(&self, offset: usize) -> u8 {
        match self {
            Self::Mmio(transport) => transport.read_config_u8(offset),
            Self::Pci(transport) => transport.read_config_u8(offset),
        }
    }

    fn shared_memory_region(&self, id: u8) -> Option<PhysicalRange> {
        match self {
            Self::Mmio(transport) => transport.shared_memory_region(id),
            Self::Pci(transport) => transport.shared_memory_region(id),
        }
    }
}

/// Builds a virtio-gpu driver on top of a [`VirtioBusTransport`] and logs its
/// display topology.
pub fn gpu_from_bus_transport<P: DmaMemory>(
    transport: VirtioBusTransport<P>,
) -> IoResult<VirtioGpuDevice<VirtioBusTransport<P>>> {
    let label = transport.transport_name();
    let device = VirtioGpuDevice::new(transport)?;
    report_gpu_online(&device, label)?;
    Ok(device)
}

/// Builds a virtio-input driver on top of a [`VirtioBusTransport`] and logs its
/// identity.
pub fn input_from_bus_transport<P: DmaMemory>(
    transport: VirtioBusTransport<P>,
) -> IoResult<crate::input::VirtioInputDevice<VirtioBusTransport<P>>> {
    let label = transport.transport_name();
    let device = crate::input::VirtioInputDevice::new(transport)?;
    crate::input::report_input_online(&device, label);
    Ok(device)
}

/// Builds a virtio-snd driver on top of a [`VirtioBusTransport`] and logs its
/// PCM capabilities.
pub fn snd_from_bus_transport<P: DmaMemory>(
    transport: VirtioBusTransport<P>,
) -> IoResult<crate::snd::VirtioSndDevice<VirtioBusTransport<P>>> {
    let label = transport.transport_name();
    let device = crate::snd::VirtioSndDevice::new(transport)?;
    crate::snd::report_snd_online(&device, label);
    Ok(device)
}

#[cfg(test)]
mod tests {
    use core::cell::RefCell;
    use core::ptr::NonNull;
    use core::sync::atomic::{AtomicU8, AtomicU16, Ordering};

    use helios_hal::io::IoError;
    use pci_types::{ConfigRegionAccess, PciAddress};

    use super::{
        BarWindow, COMMON_CFG_BYTES, COMMON_CONFIG_GENERATION, MAX_VIRTQUEUES,
        MODERN_DEVICE_ID_BASE, MsixBinding, PCI_CAP_ID_VENDOR, PCI_REG_CAPABILITY_POINTER,
        PCI_REG_STATUS_COMMAND, PCI_STATUS_CAPABILITIES_LIST, SharedMemoryRegions,
        VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_ISR_CFG, VIRTIO_PCI_CAP_NOTIFY_CFG, VirtioPciBus,
        VirtioPciTransport, device_type_from_ids, parse_capabilities,
    };
    use crate::bus::IdentityDmaPool;
    use crate::transport::{DeviceType, InterruptStatus, VirtioTransport};

    /// Minimal 256-byte PCI configuration space for capability-walk tests.
    struct FakeConfigSpace {
        bytes: RefCell<[u8; 256]>,
    }

    impl FakeConfigSpace {
        fn new() -> Self {
            let space = Self {
                bytes: RefCell::new([0; 256]),
            };
            space.write_u32(
                PCI_REG_STATUS_COMMAND,
                u32::from(PCI_STATUS_CAPABILITIES_LIST) << 16,
            );
            space
        }

        fn write_u32(&self, offset: u16, value: u32) {
            assert!(offset.is_multiple_of(4));
            let start = usize::from(offset);
            self.bytes.borrow_mut()[start..start + 4].copy_from_slice(&value.to_le_bytes());
        }

        fn write_cap_header(&self, offset: u16, id: u8, next: u8, len: u8, cfg_type: u8) {
            let word = u32::from(id)
                | (u32::from(next) << 8)
                | (u32::from(len) << 16)
                | (u32::from(cfg_type) << 24);
            self.write_u32(offset, word);
        }
    }

    impl ConfigRegionAccess for FakeConfigSpace {
        unsafe fn read(&self, _address: PciAddress, offset: u16) -> u32 {
            assert!(
                offset.is_multiple_of(4),
                "PCI config read at unaligned offset {offset:#x}"
            );
            let start = usize::from(offset);
            let bytes = self.bytes.borrow();
            u32::from_le_bytes(
                bytes[start..start + 4]
                    .try_into()
                    .expect("4-byte config slice"),
            )
        }

        unsafe fn write(&self, _address: PciAddress, offset: u16, value: u32) {
            self.write_u32(offset, value);
        }
    }

    fn pci_transport_with_windows(
        common: &mut [u8; COMMON_CFG_BYTES],
        isr: BarWindow,
        msix: Option<MsixBinding>,
    ) -> VirtioPciTransport<IdentityDmaPool> {
        VirtioPciTransport {
            bus: VirtioPciBus {
                device_config: None,
                dma: IdentityDmaPool,
            },
            common: BarWindow {
                base: NonNull::from(&mut common[0]),
                len: common.len(),
            },
            notify: BarWindow {
                base: NonNull::dangling(),
                len: 0,
            },
            isr,
            notify_off_multiplier: 0,
            device_type: DeviceType::Network,
            msix,
            queue_notify_offsets: [const { AtomicU16::new(0) }; MAX_VIRTQUEUES],
            shared_memory: SharedMemoryRegions::new(),
        }
    }

    #[test]
    fn an_intx_function_reports_the_interrupt_cause_from_its_isr() {
        let mut common = [0_u8; COMMON_CFG_BYTES];
        let isr_byte = AtomicU8::new(0);
        let transport = pci_transport_with_windows(
            &mut common,
            BarWindow {
                base: NonNull::new(isr_byte.as_ptr()).expect("non-null atomic byte"),
                len: 1,
            },
            None,
        );

        assert_eq!(transport.ack_interrupt(), InterruptStatus::none());

        isr_byte.store(1, Ordering::Relaxed);
        assert_eq!(
            transport.ack_interrupt(),
            InterruptStatus {
                used_buffer: true,
                config_change: false,
            }
        );

        isr_byte.store(2, Ordering::Relaxed);
        assert_eq!(
            transport.ack_interrupt(),
            InterruptStatus {
                used_buffer: false,
                config_change: true,
            }
        );

        isr_byte.store(3, Ordering::Relaxed);
        assert_eq!(
            transport.ack_interrupt(),
            InterruptStatus {
                used_buffer: true,
                config_change: true,
            }
        );
    }

    /// With MSI-X bound, `ack_interrupt` must not touch the ISR window
    /// at all (virtio 1.2 §4.1.4.5): a zero-length ISR window panics on
    /// any read, proving no MMIO read occurs.
    #[test]
    fn an_msix_function_acknowledges_without_reading_isr() {
        let mut common = [0_u8; COMMON_CFG_BYTES];
        let transport = pci_transport_with_windows(
            &mut common,
            BarWindow {
                base: NonNull::dangling(),
                len: 0,
            },
            Some(MsixBinding::shared(0)),
        );

        let status = transport.ack_interrupt();
        assert_eq!(status, InterruptStatus::indistinguishable());
        assert!(status.config_change);
        assert!(status.used_buffer);
    }

    #[test]
    fn pci_transport_reads_config_generation_from_common_cfg() {
        let mut common = [0_u8; COMMON_CFG_BYTES];
        common[COMMON_CONFIG_GENERATION] = 0x5a;
        let transport = pci_transport_with_windows(
            &mut common,
            BarWindow {
                base: NonNull::dangling(),
                len: 0,
            },
            Some(MsixBinding::shared(0)),
        );

        assert_eq!(transport.config_generation(), 0x5a);
    }

    #[test]
    fn capability_walk_masks_reserved_low_bits_and_parses_virtio_caps() {
        let space = FakeConfigSpace::new();
        // Low two bits set on both the initial pointer and each next pointer
        // must be masked per PCI Local Bus Spec §6.7 so every read stays aligned.
        space.write_u32(PCI_REG_CAPABILITY_POINTER, 0x43);
        space.write_cap_header(0x40, PCI_CAP_ID_VENDOR, 0x55, 16, VIRTIO_PCI_CAP_COMMON_CFG);
        space.write_u32(0x44, 4);
        space.write_u32(0x48, 0x0000);
        space.write_u32(0x4c, 0x38);

        space.write_cap_header(0x54, PCI_CAP_ID_VENDOR, 0x6a, 20, VIRTIO_PCI_CAP_NOTIFY_CFG);
        space.write_u32(0x58, 4);
        space.write_u32(0x5c, 0x1000);
        space.write_u32(0x60, 0x1000);
        space.write_u32(0x64, 4);

        // Next pointer 0x03 masks to 0x00, terminating the list cleanly.
        space.write_cap_header(0x68, PCI_CAP_ID_VENDOR, 0x03, 16, VIRTIO_PCI_CAP_ISR_CFG);
        space.write_u32(0x6c, 4);
        space.write_u32(0x70, 0x2000);
        space.write_u32(0x74, 0x10);

        let caps = parse_capabilities(&space, PciAddress::new(0, 0, 1, 0))
            .expect("valid capability list should parse");
        assert!(caps.common.is_some());
        assert_eq!(caps.notify_off_multiplier, Some(4));
        assert!(caps.isr.is_some());
    }

    #[test]
    fn capability_walk_rejects_a_looping_list() {
        let space = FakeConfigSpace::new();
        space.write_u32(PCI_REG_CAPABILITY_POINTER, 0x40);
        // 0x40 -> 0x50 -> 0x40 forms a cycle.
        space.write_cap_header(0x40, 0x05, 0x50, 0, 0);
        space.write_cap_header(0x50, 0x05, 0x40, 0, 0);

        let result = parse_capabilities(&space, PciAddress::new(0, 0, 2, 0));
        assert!(
            matches!(result, Err(IoError::InvalidDeviceConfig(_))),
            "a looping capability list must fail with InvalidDeviceConfig"
        );
    }

    #[test]
    fn capability_walk_rejects_a_pointer_below_0x40() {
        let space = FakeConfigSpace::new();
        space.write_u32(PCI_REG_CAPABILITY_POINTER, 0x40);
        space.write_cap_header(0x40, 0x05, 0x20, 0, 0);

        let result = parse_capabilities(&space, PciAddress::new(0, 0, 3, 0));
        assert!(
            matches!(result, Err(IoError::InvalidDeviceConfig(_))),
            "a pointer into the standard PCI header must fail with InvalidDeviceConfig"
        );
    }

    #[test]
    fn capability_walk_rejects_vendor_capability_past_config_space() {
        let space = FakeConfigSpace::new();
        space.write_u32(PCI_REG_CAPABILITY_POINTER, 0xf4);
        space.write_cap_header(0xf4, PCI_CAP_ID_VENDOR, 0x00, 16, VIRTIO_PCI_CAP_COMMON_CFG);

        let result = parse_capabilities(&space, PciAddress::new(0, 0, 4, 0));
        assert!(
            matches!(result, Err(IoError::InvalidDeviceConfig(_))),
            "a vendor capability running past 0x100 must fail with InvalidDeviceConfig"
        );
    }

    #[test]
    fn modern_device_ids_encode_the_virtio_type() {
        assert_eq!(
            device_type_from_ids(MODERN_DEVICE_ID_BASE + 1, 0),
            Some(DeviceType::Network)
        );
        assert_eq!(
            device_type_from_ids(MODERN_DEVICE_ID_BASE + 9, 0),
            Some(DeviceType::_9P)
        );
    }

    #[test]
    fn transitional_device_ids_take_the_type_from_the_subsystem_id() {
        assert_eq!(device_type_from_ids(0x1000, 1), Some(DeviceType::Network));
        assert_eq!(device_type_from_ids(0x1009, 9), Some(DeviceType::_9P));
    }

    #[test]
    fn non_virtio_device_ids_are_rejected() {
        assert_eq!(device_type_from_ids(0x2000, 1), None);
        assert_eq!(device_type_from_ids(MODERN_DEVICE_ID_BASE + 0x20, 0), None);
    }

    /// A function whose queues share one message must keep pointing
    /// every structure at that entry, however many queues it has.
    #[test]
    fn a_shared_binding_points_every_queue_at_one_entry() {
        let binding = MsixBinding::shared(0);
        for queue in 0..8 {
            assert_eq!(binding.vector_for_queue(queue), 0);
        }
    }

    /// Queue `i` takes entry `queues + i`, which is what delivers its
    /// completions to the processor that drains it.
    #[test]
    fn a_per_queue_binding_gives_each_queue_its_own_entry() {
        // Entry zero is the configuration change; the queues follow it.
        let binding = MsixBinding::per_queue(0, 1, 4);
        for queue in 0..4 {
            assert_eq!(binding.vector_for_queue(queue), 1 + queue);
        }
    }

    /// A device with more queues than the backend has vectors keeps
    /// working: the tail shares the last entry, which costs those pairs
    /// a cross-core hand-off but never leaves them silent.
    #[test]
    fn queues_past_the_vector_count_share_the_last_entry() {
        let binding = MsixBinding::per_queue(0, 1, 4);
        for queue in 4..16 {
            assert_eq!(binding.vector_for_queue(queue), 4);
        }
    }

    /// virtio-net keeps a pair's two queues at `2 * pair` and
    /// `2 * pair + 1`, and one processor drains both. Splitting them
    /// across two entries is what sent a single-queue function's
    /// transmit completions to a vector no processor had a handler for.
    #[test]
    fn both_halves_of_a_queue_pair_raise_the_pair_entry() {
        // Entry zero is the configuration change; the pairs follow it.
        let binding = MsixBinding::per_queue_pair(0, 1, 4);
        for pair in 0..4 {
            assert_eq!(binding.vector_for_queue(2 * pair), 1 + pair);
            assert_eq!(binding.vector_for_queue(2 * pair + 1), 1 + pair);
        }
    }

    /// The control queue sits past every pair, at `2 * max_pairs`, so a
    /// function whose table has room for more pairs than the device
    /// carries still points it at an entry — which is why the backend
    /// has to route every entry it programs, not only the ones its
    /// queue pairs use.
    #[test]
    fn the_control_queue_lands_on_an_entry_of_its_own_group() {
        let binding = MsixBinding::per_queue_pair(0, 1, 3);
        assert_eq!(binding.vector_for_queue(2), 2);
    }

    #[test]
    #[should_panic(expected = "at least one queue per entry")]
    fn a_grouped_binding_needs_a_queue_per_entry() {
        let _ = MsixBinding::per_queue_group(0, 1, 4, 0);
    }

    #[test]
    #[should_panic(expected = "at least one queue entry")]
    fn a_per_queue_binding_needs_a_queue_entry() {
        let _ = MsixBinding::per_queue(0, 1, 0);
    }
}
