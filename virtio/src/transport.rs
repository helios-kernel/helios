use bitflags::bitflags;
use helios_hal::io::{IoError, IoResult};
use helios_hal::iommu::PhysicalRange;

use crate::bus::DeviceBus;

const MAGIC_VALUE: u32 = 0x7472_6976;
const MODERN_VERSION: u32 = 2;

const REG_MAGIC_VALUE: usize = 0x000;
const REG_VERSION: usize = 0x004;
const REG_DEVICE_ID: usize = 0x008;
const REG_DEVICE_FEATURES: usize = 0x010;
const REG_DEVICE_FEATURES_SEL: usize = 0x014;
const REG_DRIVER_FEATURES: usize = 0x020;
const REG_DRIVER_FEATURES_SEL: usize = 0x024;
const REG_QUEUE_SEL: usize = 0x030;
const REG_QUEUE_NUM_MAX: usize = 0x034;
const REG_QUEUE_NUM: usize = 0x038;
const REG_QUEUE_READY: usize = 0x044;
const REG_QUEUE_NOTIFY: usize = 0x050;
const REG_INTERRUPT_STATUS: usize = 0x060;
const REG_INTERRUPT_ACK: usize = 0x064;
const REG_STATUS: usize = 0x070;
const REG_QUEUE_DESC_LOW: usize = 0x080;
const REG_QUEUE_DESC_HIGH: usize = 0x084;
const REG_QUEUE_DRIVER_LOW: usize = 0x090;
const REG_QUEUE_DRIVER_HIGH: usize = 0x094;
const REG_QUEUE_DEVICE_LOW: usize = 0x0a0;
const REG_QUEUE_DEVICE_HIGH: usize = 0x0a4;
/// Shared-memory region selector and the four registers its answer is
/// read out of (virtio 1.2 §4.2.2). A device that publishes no region
/// under the selected id answers with a length of all ones.
const REG_SHM_SEL: usize = 0x0ac;
const REG_SHM_LEN_LOW: usize = 0x0b0;
const REG_SHM_LEN_HIGH: usize = 0x0b4;
const REG_SHM_BASE_LOW: usize = 0x0b8;
const REG_SHM_BASE_HIGH: usize = 0x0bc;
/// `ConfigGeneration` (virtio 1.2 §4.2.2): incremented by the device
/// whenever any field in device-specific configuration space changes.
const REG_CONFIG_GENERATION: usize = 0x0fc;
const CONFIG_SPACE_OFFSET: usize = 0x100;

/// Maximum status-register polls while waiting for a virtio-mmio reset
/// to complete (virtio 1.2 §4.2.2.1). Each poll is an MMIO read (roughly
/// 0.1–2 µs on real hardware or KVM), so one million polls allow hundreds
/// of milliseconds for a slow device while still failing fast if hardware
/// refuses to clear `REG_STATUS`. Under Miri, use a small bound so the
/// stuck-reset fail-fast test exercises the same loop without spinning a
/// million interpreted iterations.
#[cfg(not(miri))]
const MMIO_RESET_MAX_POLLS: usize = 1_000_000;
#[cfg(miri)]
const MMIO_RESET_MAX_POLLS: usize = 64;

/// The virtio device kinds this kernel drives.
///
/// A device id that is absent here is one no Helios driver claims; the
/// transports reject it rather than mapping it to a placeholder. Early
/// boot and the panic path always stay on the platform UART; `Console`
/// carries runtime kernel console records over DMA once virtio is up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum DeviceType {
    Network = 1,
    Block = 2,
    /// virtio-console: single-port DMA console transport carrying runtime
    /// kernel log and audit records after virtio discovery.
    Console = 3,
    Entropy = 4,
    MemoryBalloon = 5,
    _9P = 9,
    /// virtio-gpu: the 2D display engine that owns the machine's
    /// scanouts and its hardware cursor plane.
    Gpu = 16,
    /// virtio-input: a keyboard, a pointer, or a tablet, reporting
    /// evdev events.
    Input = 18,
    /// virtio-vsock: the host/guest socket transport the inspector RPC
    /// and the debugger ride on.
    Vsock = 19,
    /// virtio-iommu: the translation unit the platform's confined
    /// devices issue their DMA through.
    Iommu = 23,
    /// virtio-snd: the sound card the machine plays PCM audio through.
    Sound = 25,
}

impl DeviceType {
    /// Maps a virtio device type id onto the device kinds this kernel
    /// drives. Every transport reports the same numbering, so the match
    /// lives here rather than once per transport.
    pub fn from_id(id: u32) -> Option<Self> {
        match id {
            1 => Some(Self::Network),
            2 => Some(Self::Block),
            3 => Some(Self::Console),
            4 => Some(Self::Entropy),
            5 => Some(Self::MemoryBalloon),
            9 => Some(Self::_9P),
            16 => Some(Self::Gpu),
            18 => Some(Self::Input),
            19 => Some(Self::Vsock),
            23 => Some(Self::Iommu),
            25 => Some(Self::Sound),
            _ => None,
        }
    }
}

bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct DeviceStatus: u32 {
        const ACKNOWLEDGE = 1 << 0;
        const DRIVER = 1 << 1;
        const DRIVER_OK = 1 << 2;
        const FEATURES_OK = 1 << 3;
        const FAILED = 1 << 7;
    }
}

bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct VirtioFeatures: u64 {
        const RING_INDIRECT_DESC = 1 << 28;
        const RING_EVENT_IDX = 1 << 29;
        const VERSION_1 = 1 << 32;
        /// VIRTIO_F_ACCESS_PLATFORM: the device issues addresses the
        /// platform translates rather than raw physical addresses.
        const ACCESS_PLATFORM = 1 << 33;
        const RING_PACKED = 1 << 34;
        const IN_ORDER = 1 << 35;
        const NOTIFICATION_DATA = 1 << 38;
        const RING_RESET = 1 << 40;
    }
}

/// Why a device raised the interrupt the driver is now servicing.
///
/// virtio has exactly two causes and one status register bit for each
/// (virtio 1.2 §4.1.4.5, §4.2.2): a virtqueue used-buffer notification
/// and a device configuration change. Drivers that own configuration
/// state — virtio-net watches its link status — need the distinction, so
/// acknowledging an interrupt reports what it was for instead of
/// swallowing the register read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterruptStatus {
    /// The device used a buffer on at least one virtqueue.
    pub used_buffer: bool,
    /// The device changed its configuration space.
    pub config_change: bool,
}

/// `VIRTIO_MMIO_INT_VRING` / ISR bit 0: a virtqueue was used.
const ISR_USED_BUFFER: u32 = 1 << 0;
/// `VIRTIO_MMIO_INT_CONFIG` / ISR bit 1: the configuration changed.
const ISR_CONFIG_CHANGE: u32 = 1 << 1;

impl InterruptStatus {
    /// Decodes an interrupt status register value.
    pub const fn from_isr(bits: u32) -> Self {
        Self {
            used_buffer: bits & ISR_USED_BUFFER != 0,
            config_change: bits & ISR_CONFIG_CHANGE != 0,
        }
    }

    /// No cause: the device did not raise this interrupt.
    pub const fn none() -> Self {
        Self {
            used_buffer: false,
            config_change: false,
        }
    }

    /// Both causes are possible and the transport cannot tell them
    /// apart.
    ///
    /// A virtio-PCI function driven through MSI-X does not touch its ISR
    /// register at all — it signals through the vector — and helios binds
    /// the configuration-change vector to the same entry as the
    /// virtqueues, so an MSI-X interrupt could be either. Reporting both
    /// keeps the driver correct: it drains its queues and re-reads the
    /// configuration it cares about, which is a register read, not a
    /// wait.
    pub const fn indistinguishable() -> Self {
        Self {
            used_buffer: true,
            config_change: true,
        }
    }

    /// Whether the device raised the interrupt for any reason at all.
    pub const fn is_pending(self) -> bool {
        self.used_buffer || self.config_change
    }
}

pub trait VirtioTransport: Send + Sync + 'static {
    type Bus: DeviceBus;

    fn bus(&self) -> &Self::Bus;
    fn device_type(&self) -> DeviceType;
    /// Resets the device and waits until its status register reads back
    /// zero (virtio 1.2 §4.1.4.3.2, §4.2.2.1).
    ///
    /// On return the device has finished resetting and is ready to
    /// accept `ACKNOWLEDGE`.
    fn reset(&self);
    fn status(&self) -> DeviceStatus;
    fn set_status(&self, status: DeviceStatus);
    fn device_features(&self) -> u64;
    fn set_driver_features(&self, features: u64);
    fn queue_max_size(&self, index: u16) -> u16;

    /// How many virtqueues the device states it presents, where the
    /// transport has a register that says so.
    ///
    /// This is the device's own count, independent of any class-specific
    /// configuration field a driver derives a queue layout from. When
    /// the two disagree the driver is about to program queues that are
    /// not there, and this is the only value that can tell it so. The
    /// MMIO register layout defines no such field.
    fn presented_queue_count(&self) -> Option<u16> {
        None
    }
    fn set_queue(
        &self,
        index: u16,
        size: u16,
        descriptor_area: u64,
        driver_area: u64,
        device_area: u64,
    );
    fn notify_queue(&self, index: u16);

    /// Kicks `index` carrying a VIRTIO_F_NOTIFICATION_DATA payload.
    ///
    /// `data` already encodes the queue index in its low half and the
    /// ring position the driver has published up to in its high half;
    /// the transport only has to deliver the whole word to the
    /// notification register.
    fn notify_queue_with_data(&self, index: u16, data: u32);

    /// Whether this transport exposes a per-queue reset register, and
    /// therefore whether VIRTIO_F_RING_RESET may be negotiated at all.
    fn supports_queue_reset(&self) -> bool;

    /// Resets a single virtqueue on the device side.
    ///
    /// On return the device has dropped every buffer the driver made
    /// available on `index` and the queue is disabled; the driver
    /// re-programs it through [`VirtioTransport::set_queue`].
    fn reset_queue(&self, index: u16) -> IoResult<()>;

    /// Acknowledges the pending interrupt and reports what it was for.
    fn ack_interrupt(&self) -> InterruptStatus;

    /// Configuration atomicity counter (virtio 1.2 §2.4, §4.1.4.3, §4.2.2).
    ///
    /// The device changes this value whenever any field in its
    /// device-specific configuration space changes, letting drivers read
    /// multi-word fields (such as virtio-blk's 64-bit `capacity`) without
    /// tearing.
    fn config_generation(&self) -> u8;

    /// Reads one 16-bit device configuration field with a 16-bit access.
    ///
    /// Required rather than derived from the dword read: the device
    /// bounds configuration accesses by the length of the structure
    /// it exposes for the negotiated features, and a dword that
    /// straddles that end reads as all-ones on both the PCI and the
    /// MMIO transport. virtio-net's `max_virtqueue_pairs` sits exactly
    /// there whenever MQ is the last feature the device offers.
    fn read_config_u16(&self, offset: usize) -> u16;

    fn read_config_u32(&self, offset: usize) -> u32;

    /// Writes one 32-bit device configuration field.
    ///
    /// Most device configuration is read-only to the driver; the fields
    /// that are not — virtio-balloon's `actual` — are how the driver
    /// reports its own state back, so the write path belongs to the
    /// transport alongside the read.
    fn write_config_u32(&self, offset: usize, value: u32);

    /// Writes one 8-bit device configuration field.
    ///
    /// Not derived from the dword write: virtio-input's configuration
    /// is a register file whose selector and sub-selector are single
    /// bytes sitting immediately before the device-owned `size` field
    /// (virtio 1.2 §5.8.5), so a dword write that covered them would
    /// also write a field the driver does not own.
    fn write_config_u8(&self, offset: usize, value: u8);

    fn read_config_u8(&self, offset: usize) -> u8 {
        let word_offset = offset & !0x3;
        let byte_index = offset & 0x3;
        self.read_config_u32(word_offset).to_le_bytes()[byte_index]
    }

    /// The physical span of the device's shared-memory region `id`,
    /// where the transport publishes one.
    ///
    /// A shared-memory region is the one place a virtio device puts
    /// *its own* memory in the guest's physical address space instead
    /// of reading the guest's (virtio 1.2 §4.1.4.7, §4.2.2).
    /// virtio-gpu's host-visible aperture is such a region, and it is
    /// the only address a host-3D blob can be mapped at.
    ///
    /// A transport whose register layout defines no such window, or a
    /// device that publishes nothing under that id, answers `None`; the
    /// driver then refuses the mapping rather than inventing an
    /// address, because a blob mapped at an address the device does not
    /// decode is memory that reads as all ones.
    fn shared_memory_region(&self, _id: u8) -> Option<PhysicalRange> {
        None
    }
}

/// Decodes what a transport's shared-memory registers answered.
///
/// Absent is spelled two ways in practice: the specification's own
/// all-ones length, and the zero a device that never implemented the
/// registers reads back. Neither describes a window, and both are the
/// same answer to a driver.
const fn shared_memory_span(base: u64, length: u64) -> Option<PhysicalRange> {
    if length == 0 || length == u64::MAX {
        return None;
    }
    Some(PhysicalRange::new(base, length))
}

pub struct VirtioMmioTransport<B: DeviceBus> {
    bus: B,
    device_type: DeviceType,
}

impl<B: DeviceBus> VirtioMmioTransport<B> {
    pub fn new(bus: B) -> IoResult<Self> {
        if bus.read_u32(REG_MAGIC_VALUE) != MAGIC_VALUE {
            return Err(IoError::Unsupported);
        }

        if bus.read_u32(REG_VERSION) != MODERN_VERSION {
            return Err(IoError::Unsupported);
        }

        let device_type =
            DeviceType::from_id(bus.read_u32(REG_DEVICE_ID)).ok_or(IoError::Unsupported)?;

        Ok(Self { bus, device_type })
    }

    fn select_queue(&self, index: u16) {
        self.bus.write_u32(REG_QUEUE_SEL, u32::from(index));
    }
}

impl<B: DeviceBus> VirtioTransport for VirtioMmioTransport<B> {
    type Bus = B;

    fn bus(&self) -> &Self::Bus {
        &self.bus
    }

    fn device_type(&self) -> DeviceType {
        self.device_type
    }

    fn reset(&self) {
        self.bus.write_u32(REG_STATUS, 0);
        // virtio 1.2 §4.2.2.1: the reset completes only once reading
        // `REG_STATUS` returns 0. This is a hardware register handshake,
        // not a wait on software state, so spinning is the right
        // primitive; the bound fails fast if a broken device refuses to
        // clear status.
        for _ in 0..MMIO_RESET_MAX_POLLS {
            if self.bus.read_u32(REG_STATUS) == 0 {
                return;
            }
            core::hint::spin_loop();
        }
        let status = self.bus.read_u32(REG_STATUS);
        panic!(
            "virtio-mmio {:?} device refused to complete reset: REG_STATUS stayed {status:#x} after {MMIO_RESET_MAX_POLLS} polls",
            self.device_type
        );
    }

    fn status(&self) -> DeviceStatus {
        DeviceStatus::from_bits_retain(self.bus.read_u32(REG_STATUS))
    }

    fn set_status(&self, status: DeviceStatus) {
        self.bus.write_u32(REG_STATUS, status.bits());
    }

    fn device_features(&self) -> u64 {
        self.bus.write_u32(REG_DEVICE_FEATURES_SEL, 0);
        let low = self.bus.read_u32(REG_DEVICE_FEATURES) as u64;
        self.bus.write_u32(REG_DEVICE_FEATURES_SEL, 1);
        let high = self.bus.read_u32(REG_DEVICE_FEATURES) as u64;
        low | (high << 32)
    }

    fn set_driver_features(&self, features: u64) {
        self.bus.write_u32(REG_DRIVER_FEATURES_SEL, 0);
        self.bus.write_u32(REG_DRIVER_FEATURES, features as u32);
        self.bus.write_u32(REG_DRIVER_FEATURES_SEL, 1);
        self.bus
            .write_u32(REG_DRIVER_FEATURES, (features >> 32) as u32);
    }

    fn queue_max_size(&self, index: u16) -> u16 {
        self.select_queue(index);
        self.bus.read_u32(REG_QUEUE_NUM_MAX) as u16
    }

    fn set_queue(
        &self,
        index: u16,
        size: u16,
        descriptor_area: u64,
        driver_area: u64,
        device_area: u64,
    ) {
        self.select_queue(index);
        self.bus.write_u32(REG_QUEUE_NUM, u32::from(size));
        self.bus
            .write_u32(REG_QUEUE_DESC_LOW, descriptor_area as u32);
        self.bus
            .write_u32(REG_QUEUE_DESC_HIGH, (descriptor_area >> 32) as u32);
        self.bus.write_u32(REG_QUEUE_DRIVER_LOW, driver_area as u32);
        self.bus
            .write_u32(REG_QUEUE_DRIVER_HIGH, (driver_area >> 32) as u32);
        self.bus.write_u32(REG_QUEUE_DEVICE_LOW, device_area as u32);
        self.bus
            .write_u32(REG_QUEUE_DEVICE_HIGH, (device_area >> 32) as u32);
        self.bus.write_u32(REG_QUEUE_READY, 1);
    }

    fn notify_queue(&self, index: u16) {
        self.bus.write_u32(REG_QUEUE_NOTIFY, u32::from(index));
    }

    fn notify_queue_with_data(&self, _index: u16, data: u32) {
        self.bus.write_u32(REG_QUEUE_NOTIFY, data);
    }

    fn supports_queue_reset(&self) -> bool {
        // The virtio-mmio register layout (virtio 1.2 §4.2.2) has no
        // per-queue reset register: QueueReady only gates whether the
        // device may use a queue, and clearing it is not defined to
        // drop the buffers already made available. VIRTIO_F_RING_RESET
        // is therefore unreachable over this transport, and
        // `negotiate` masks the bit out for us.
        false
    }

    fn reset_queue(&self, _index: u16) -> IoResult<()> {
        Err(IoError::Unsupported)
    }

    fn ack_interrupt(&self) -> InterruptStatus {
        let status = self.bus.read_u32(REG_INTERRUPT_STATUS);
        if status != 0 {
            self.bus.write_u32(REG_INTERRUPT_ACK, status);
        }
        InterruptStatus::from_isr(status)
    }

    fn config_generation(&self) -> u8 {
        self.bus.read_u32(REG_CONFIG_GENERATION) as u8
    }

    fn read_config_u16(&self, offset: usize) -> u16 {
        self.bus.read_u16(CONFIG_SPACE_OFFSET + offset)
    }

    fn read_config_u32(&self, offset: usize) -> u32 {
        self.bus.read_u32(CONFIG_SPACE_OFFSET + offset)
    }

    fn write_config_u32(&self, offset: usize, value: u32) {
        self.bus.write_u32(CONFIG_SPACE_OFFSET + offset, value);
    }

    fn write_config_u8(&self, offset: usize, value: u8) {
        self.bus.write_u8(CONFIG_SPACE_OFFSET + offset, value);
    }

    fn read_config_u8(&self, offset: usize) -> u8 {
        self.bus.read_u8(CONFIG_SPACE_OFFSET + offset)
    }

    /// Reads the region out of the selector register file.
    ///
    /// The selector is written before the four value registers are
    /// read, exactly as the queue selector is, and for the same reason:
    /// the registers are one window onto whichever region was last
    /// named. Bring-up is single-processor and no other task can be
    /// between the write and the reads.
    fn shared_memory_region(&self, id: u8) -> Option<PhysicalRange> {
        self.bus.write_u32(REG_SHM_SEL, u32::from(id));
        let length = u64::from(self.bus.read_u32(REG_SHM_LEN_LOW))
            | (u64::from(self.bus.read_u32(REG_SHM_LEN_HIGH)) << 32);
        let base = u64::from(self.bus.read_u32(REG_SHM_BASE_LOW))
            | (u64::from(self.bus.read_u32(REG_SHM_BASE_HIGH)) << 32);
        shared_memory_span(base, length)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DeviceStatus, DeviceType, InterruptStatus, REG_CONFIG_GENERATION, REG_DRIVER_FEATURES,
        REG_DRIVER_FEATURES_SEL, REG_INTERRUPT_ACK, REG_INTERRUPT_STATUS, REG_QUEUE_DESC_HIGH,
        REG_QUEUE_DESC_LOW, REG_QUEUE_DEVICE_HIGH, REG_QUEUE_DEVICE_LOW, REG_QUEUE_DRIVER_HIGH,
        REG_QUEUE_DRIVER_LOW, REG_QUEUE_NOTIFY, REG_QUEUE_NUM, REG_QUEUE_READY, REG_QUEUE_SEL,
        REG_SHM_BASE_HIGH, REG_SHM_BASE_LOW, REG_SHM_LEN_HIGH, REG_SHM_LEN_LOW, REG_SHM_SEL,
        REG_STATUS, VirtioFeatures, VirtioMmioTransport, VirtioTransport,
    };
    use crate::bus::{DeviceBus, IdentityDmaPool};
    use crate::testing::MmioRegisterBus;
    use core::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn mmio_transport_reads_identity_and_programs_queue() {
        let bus = MmioRegisterBus::new(
            DeviceType::Block,
            VirtioFeatures::RING_EVENT_IDX.bits() | VirtioFeatures::VERSION_1.bits(),
        );
        let transport = VirtioMmioTransport::new(bus).expect("transport should initialize");

        assert_eq!(transport.device_type(), DeviceType::Block);
        assert_eq!(
            transport.device_features(),
            VirtioFeatures::RING_EVENT_IDX.bits() | VirtioFeatures::VERSION_1.bits()
        );

        transport.set_status(DeviceStatus::ACKNOWLEDGE | DeviceStatus::DRIVER);
        assert_eq!(transport.bus().register(REG_STATUS), 0b11);

        transport.set_driver_features(VirtioFeatures::VERSION_1.bits());
        assert_eq!(transport.bus().register(REG_DRIVER_FEATURES_SEL), 1);
        assert_eq!(transport.bus().register(REG_DRIVER_FEATURES), 1);

        transport.set_queue(
            0,
            8,
            0x1122_3344_5566_7788,
            0x99aa_bbcc_ddee_ff00,
            0x1234_5678_9abc_def0,
        );
        assert_eq!(transport.bus().register(REG_QUEUE_SEL), 0);
        assert_eq!(transport.bus().register(REG_QUEUE_NUM), 8);
        assert_eq!(transport.bus().register(REG_QUEUE_DESC_LOW), 0x5566_7788);
        assert_eq!(transport.bus().register(REG_QUEUE_DESC_HIGH), 0x1122_3344);
        assert_eq!(transport.bus().register(REG_QUEUE_DRIVER_LOW), 0xddee_ff00);
        assert_eq!(transport.bus().register(REG_QUEUE_DRIVER_HIGH), 0x99aa_bbcc);
        assert_eq!(transport.bus().register(REG_QUEUE_DEVICE_LOW), 0x9abc_def0);
        assert_eq!(transport.bus().register(REG_QUEUE_DEVICE_HIGH), 0x1234_5678);
        assert_eq!(transport.bus().register(REG_QUEUE_READY), 1);

        transport.bus().write_u32(REG_INTERRUPT_STATUS, 3);
        assert_eq!(
            transport.ack_interrupt(),
            InterruptStatus {
                used_buffer: true,
                config_change: true,
            }
        );
        assert_eq!(transport.bus().register(REG_INTERRUPT_ACK), 3);

        transport.notify_queue(0);
        assert_eq!(transport.bus().register(REG_QUEUE_NOTIFY), 0);

        // VIRTIO_F_NOTIFICATION_DATA replaces the bare queue index with
        // the index plus the published ring position.
        transport.notify_queue_with_data(0, 0x0007_0000);
        assert_eq!(transport.bus().register(REG_QUEUE_NOTIFY), 0x0007_0000);

        assert_eq!(transport.read_config_u32(0), 0xfeed_beef);
    }

    /// The two interrupt causes have to be told apart: virtio-net
    /// re-reads its link status on a configuration change, and a driver
    /// that treated every interrupt as a used-buffer notification would
    /// never see the link move.
    #[test]
    fn mmio_transport_reports_each_interrupt_cause_separately() {
        let bus = MmioRegisterBus::new(DeviceType::Network, VirtioFeatures::VERSION_1.bits());
        let transport = VirtioMmioTransport::new(bus).expect("transport should initialize");

        assert_eq!(transport.ack_interrupt(), InterruptStatus::none());
        assert_eq!(transport.bus().register(REG_INTERRUPT_ACK), 0);

        transport.bus().write_u32(REG_INTERRUPT_STATUS, 1);
        let status = transport.ack_interrupt();
        assert!(status.used_buffer);
        assert!(!status.config_change);
        assert_eq!(transport.bus().register(REG_INTERRUPT_ACK), 1);

        transport.bus().write_u32(REG_INTERRUPT_STATUS, 2);
        let status = transport.ack_interrupt();
        assert!(!status.used_buffer);
        assert!(status.config_change);
        assert!(status.is_pending());
        assert_eq!(transport.bus().register(REG_INTERRUPT_ACK), 2);
    }

    /// The window a device publishes is read out of the selector
    /// register file, in the 64-bit halves the layout puts it in.
    #[test]
    fn mmio_transport_reads_a_published_shared_memory_region() {
        let bus = MmioRegisterBus::new(DeviceType::Gpu, VirtioFeatures::VERSION_1.bits());
        bus.write_u32(REG_SHM_LEN_LOW, 0x0010_0000);
        bus.write_u32(REG_SHM_LEN_HIGH, 0);
        bus.write_u32(REG_SHM_BASE_LOW, 0x4000_0000);
        bus.write_u32(REG_SHM_BASE_HIGH, 0x0000_0001);
        let transport = VirtioMmioTransport::new(bus).expect("transport should initialize");

        let region = transport
            .shared_memory_region(0)
            .expect("the device published a window");

        assert_eq!(transport.bus().register(REG_SHM_SEL), 0);
        assert_eq!(region.start, 0x1_4000_0000);
        assert_eq!(region.bytes, 0x0010_0000);
    }

    /// A device that publishes nothing under the selected id answers
    /// with the specification's all-ones length, and one that never
    /// implemented the registers reads back zero. Neither describes a
    /// window, and the driver is told so rather than being handed an
    /// address the device does not decode.
    #[test]
    fn mmio_transport_reports_an_absent_shared_memory_region_as_absent() {
        let bus = MmioRegisterBus::new(DeviceType::Gpu, VirtioFeatures::VERSION_1.bits());
        let transport = VirtioMmioTransport::new(bus).expect("transport should initialize");
        assert!(
            transport.shared_memory_region(0).is_none(),
            "a register file that was never written publishes nothing"
        );

        transport.bus().write_u32(REG_SHM_LEN_LOW, u32::MAX);
        transport.bus().write_u32(REG_SHM_LEN_HIGH, u32::MAX);
        transport.bus().write_u32(REG_SHM_BASE_LOW, 0x4000_0000);
        assert!(
            transport.shared_memory_region(1).is_none(),
            "an all-ones length is how the specification spells 'no such region'"
        );
    }

    #[test]
    fn mmio_transport_cannot_reset_a_single_queue() {
        let bus = MmioRegisterBus::new(DeviceType::Block, VirtioFeatures::VERSION_1.bits());
        let transport = VirtioMmioTransport::new(bus).expect("transport should initialize");

        assert!(!transport.supports_queue_reset());
        transport
            .reset_queue(0)
            .expect_err("virtio-mmio defines no per-queue reset register");
    }

    #[test]
    fn mmio_transport_reads_config_generation() {
        let bus = MmioRegisterBus::new(DeviceType::Block, VirtioFeatures::VERSION_1.bits());
        bus.write_u32(REG_CONFIG_GENERATION, 0x1234_00ab);
        let transport = VirtioMmioTransport::new(bus).expect("transport should initialize");

        assert_eq!(transport.config_generation(), 0xab);
    }

    /// A bus whose status register stays non-zero for a fixed number of
    /// reads after a reset write, modeling hardware that finishes its
    /// reset asynchronously (virtio 1.2 §4.2.2.1).
    struct DelayedResetBus {
        inner: MmioRegisterBus,
        nonzero_reads_remaining: AtomicUsize,
        status_reads: AtomicUsize,
        stuck: bool,
    }

    impl DeviceBus for DelayedResetBus {
        type DmaPool = IdentityDmaPool;

        fn read_u16(&self, offset: usize) -> u16 {
            self.inner.read_u16(offset)
        }

        fn read_u32(&self, offset: usize) -> u32 {
            if offset == REG_STATUS {
                self.status_reads.fetch_add(1, Ordering::Relaxed);
                if self.stuck {
                    return DeviceStatus::DRIVER_OK.bits();
                }
                let remaining = self.nonzero_reads_remaining.load(Ordering::Relaxed);
                if remaining > 0 {
                    self.nonzero_reads_remaining
                        .store(remaining - 1, Ordering::Relaxed);
                    return DeviceStatus::DRIVER_OK.bits();
                }
            }
            self.inner.read_u32(offset)
        }

        fn write_u8(&self, offset: usize, value: u8) {
            self.inner.write_u8(offset, value);
        }

        fn write_u32(&self, offset: usize, value: u32) {
            self.inner.write_u32(offset, value);
        }

        fn dma(&self) -> &Self::DmaPool {
            self.inner.dma()
        }
    }

    #[test]
    fn mmio_reset_polls_status_until_zero() {
        let bus = DelayedResetBus {
            inner: MmioRegisterBus::new(DeviceType::Block, VirtioFeatures::VERSION_1.bits()),
            nonzero_reads_remaining: AtomicUsize::new(4),
            status_reads: AtomicUsize::new(0),
            stuck: false,
        };
        let transport = VirtioMmioTransport::new(bus).expect("transport should initialize");

        transport.reset();

        assert_eq!(transport.bus().status_reads.load(Ordering::Relaxed), 5);
        assert_eq!(transport.status(), DeviceStatus::empty());
    }

    #[test]
    #[should_panic(expected = "refused to complete reset")]
    fn mmio_reset_fails_fast_when_status_never_clears() {
        let bus = DelayedResetBus {
            inner: MmioRegisterBus::new(DeviceType::Block, VirtioFeatures::VERSION_1.bits()),
            nonzero_reads_remaining: AtomicUsize::new(0),
            status_reads: AtomicUsize::new(0),
            stuck: true,
        };
        let transport = VirtioMmioTransport::new(bus).expect("transport should initialize");

        transport.reset();
    }
}
