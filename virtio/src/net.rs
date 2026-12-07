//! virtio-net driver.
//!
//! Receive memory rule: every buffer the device ever writes into is
//! allocated once, at bring-up, and recycled for the lifetime of the
//! device. Nothing on the receive path allocates per packet.
//!
//! Two pools per queue pair carry that. The receive ring is backed by
//! one page-granular slot per descriptor, handed to the device as a
//! single writable buffer; a frame that fits one slot is delivered as an
//! owning [`RxFrame`] borrowing that slot, so the common path copies
//! nothing. With `VIRTIO_NET_F_MRG_RXBUF` the device may spread one
//! frame across several consecutive slots, and since the network stack
//! parses contiguous frames those chains are assembled into a buffer
//! from the second pool: a small set of maximum-size frame buffers,
//! sized so the pool can absorb every byte the receive ring can hold.
//! The assembled frame borrows its pool buffer the same way, and the
//! buffer returns to the pool when the stack drops the frame. A drain
//! that finds the pool empty stops and leaves the used entries in the
//! ring for the next call rather than dropping frames.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use bytes::Bytes;
use core::alloc::Layout;
use core::cell::UnsafeCell;
use core::future::Future;
use core::mem::size_of;
use core::num::NonZeroU16;
use core::ops::Range;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use crossbeam_utils::CachePadded;

use helios_hal::cpu::ProcessorId;
use helios_hal::dma::{DmaBuffer, DmaMemory, DmaSpaceMark};
use helios_hal::io::{IoError, IoResult};
use helios_hal::iommu::DmaAccess;
use helios_netstack::{
    ChecksumOffload, DEFAULT_POLL_BUDGET, EventDeliveryCapabilities, FlowHash,
    InterfaceCapabilities, InterfaceEventMark, LinkState, QueueTopology, RSS_INDIRECTION_ENTRIES,
    RSS_KEY_BYTES, RxChecksumReport, RxFrameOffload, STANDARD_RSS_KEY, SegmentationOffload,
    rss_indirection_entry,
};
use spin::Mutex as SpinMutex;

use crate::bus::DeviceBus;
use crate::features::{NegotiatedFeatures, RING_FEATURES, negotiate_with, renegotiate};
use crate::notify::Notify;
use crate::queue::{TransportBuffer, UsedRingView, VirtQueue};
use crate::resume::{DeviceReset, Lost, QuiesceError, ReinitError, conclude, driver_ok, settle};
use crate::transport::{DeviceStatus, DeviceType, VirtioTransport};

const NET_QUEUE_SIZE: u16 = 256;
/// Receive buffers are always a single writable descriptor.
const RX_CHAIN_LIMIT: u16 = 1;
/// Receive slot granularity. A page per descriptor is what makes
/// `VIRTIO_NET_F_MRG_RXBUF` worth negotiating: MTU-sized frames leave
/// most of a slot unused, while a device-coalesced large receive frame
/// spans as many slots as it needs instead of forcing every slot to be
/// 64 KiB.
const RX_PAGE_BYTES: usize = 4096;
/// Largest Ethernet frame a device with receive segmentation offload may
/// deliver (virtio 1.2 §5.1.6.3.1 sizes its non-mergeable receive
/// buffers at this plus the 12-byte header).
const MAX_LARGE_RECEIVE_FRAME_BYTES: usize = 65_550;
/// Largest oversized frame the driver submits to a segmenting device.
/// An IP length field describes at most 65535 bytes of packet, and the
/// Ethernet header the device replicates in front of every segment
/// rides on top of it.
const MAX_SEGMENTED_TRANSMIT_FRAME_BYTES: usize = u16::MAX as usize + ETH_HEADER_LEN;
/// Upper bound on the reassembly buffers one queue pair keeps. Without
/// receive segmentation offload a frame barely outgrows a page, so the
/// byte-capacity rule alone would allocate hundreds of them for chains
/// that a well-behaved device never even produces.
const MAX_RX_REASSEMBLY_BUFFERS: usize = 64;
/// A transmit frame is either one slot-resident buffer or a slot-resident
/// header prefix chained to an external payload.
///
/// Two is the deliberate ceiling, not a placeholder. Everything the
/// network stack hands the driver is a header prefix plus at most one
/// refcounted payload buffer, and that buffer is a single allocation
/// from the device's DMA pool, contiguous in the device's address
/// space. A third descriptor would have no
/// producer, and with `VIRTIO_F_INDIRECT_DESC` the limit also sizes the
/// indirect table allocated for every descriptor in the ring, so
/// widening it speculatively costs memory on every queue pair.
const TX_CHAIN_LIMIT: u16 = 2;
/// Alignment of a transmit payload buffer: a cache line of the target,
/// so two payloads never share one.
const PAYLOAD_ALIGNMENT: usize = core::mem::align_of::<CachePadded<u8>>();
/// A control command is a read-only command buffer plus a writable ack.
const CONTROL_CHAIN_LIMIT: u16 = 2;
const DESCRIPTOR_BITSET_WORDS: usize = (NET_QUEUE_SIZE as usize).div_ceil(usize::BITS as usize);
const ETH_HEADER_LEN: usize = 14;
const DEFAULT_IP_MTU: usize = 1500;
/// VIRTIO_NET_F_CSUM: the driver may submit frames with partial
/// checksums that the device completes from csum_start/csum_offset.
const NET_FEATURE_CSUM: u64 = 1 << 0;
/// VIRTIO_NET_F_HOST_TSO4/6: the device performs TCP segmentation, so
/// the driver may submit one oversized segment with GSO metadata.
const NET_FEATURE_HOST_TSO4: u64 = 1 << 11;
const NET_FEATURE_HOST_TSO6: u64 = 1 << 12;
/// VIRTIO_NET_F_HOST_ECN: the device segments ECN-capable TCP, so the
/// driver may set `VIRTIO_NET_HDR_GSO_ECN` on an oversized frame whose
/// header template carries CWR. A modifier on a TSO family, never
/// requested on its own.
const NET_FEATURE_HOST_ECN: u64 = 1 << 13;
const NET_FEATURE_MAC: u64 = 1 << 5;
const NET_FEATURE_STATUS: u64 = 1 << 16;
const NET_FEATURE_MTU: u64 = 1 << 3;
/// VIRTIO_NET_F_GUEST_CSUM: the driver accepts frames whose transport
/// checksum the device either validated or left partial, so the stack
/// can skip a software verification per frame.
const NET_FEATURE_GUEST_CSUM: u64 = 1 << 1;
/// VIRTIO_NET_F_GUEST_TSO4/6, _GUEST_ECN, _GUEST_UFO: the driver accepts
/// receive frames the device coalesced out of several wire segments.
/// All four require GUEST_CSUM, and ECN additionally requires one of the
/// TSO families (virtio 1.2 §5.1.3.1).
const NET_FEATURE_GUEST_TSO4: u64 = 1 << 7;
const NET_FEATURE_GUEST_TSO6: u64 = 1 << 8;
const NET_FEATURE_GUEST_ECN: u64 = 1 << 9;
const NET_FEATURE_GUEST_UFO: u64 = 1 << 10;
/// VIRTIO_NET_F_MRG_RXBUF: the device may spread one receive frame
/// across several buffers, reporting the count in the header's
/// `num_buffers`. Required for large receive offload with buffers
/// smaller than 64 KiB.
const NET_FEATURE_MRG_RXBUF: u64 = 1 << 15;
/// Byte offset of the `status` field in the virtio-net configuration
/// space (mac[6], status[2], max_virtqueue_pairs[2], mtu[2]).
const NET_CONFIG_STATUS_OFFSET: usize = 6;
/// `max_virtqueue_pairs`, after mac[6] and status[2]. It exists only
/// once VIRTIO_NET_F_MQ is negotiated, and on a device that offers
/// nothing past MQ it is also the last field: the configuration
/// structure ends at byte 10, so the field is read with the 16-bit
/// access the spec requires rather than as part of a dword.
const NET_CONFIG_MAX_VIRTQUEUE_PAIRS_OFFSET: usize = 8;
/// `mtu`, after `max_virtqueue_pairs`; present once VIRTIO_NET_F_MTU is
/// negotiated.
const NET_CONFIG_MTU_OFFSET: usize = 10;
/// `duplex`, after mac[6], status[2], max_virtqueue_pairs[2], mtu[2]
/// and speed[4]. The RSS limits share its aligned dword.
const NET_CONFIG_DUPLEX_OFFSET: usize = 16;
/// `rss_max_key_size`, after mac[6], status[2], max_virtqueue_pairs[2],
/// mtu[2], speed[4] and duplex[1].
const NET_CONFIG_RSS_MAX_KEY_SIZE_OFFSET: usize = 17;
/// `rss_max_indirection_table_length`, the entry count the device can
/// hold minus one is *not* what this reports: it is the length itself.
const NET_CONFIG_RSS_MAX_TABLE_LEN_OFFSET: usize = 18;
/// `supported_hash_types`.
const NET_CONFIG_SUPPORTED_HASH_TYPES_OFFSET: usize = 20;
/// VIRTIO_NET_S_LINK_UP: the device reports carrier in `status`.
const NET_STATUS_LINK_UP: u16 = 1;
/// VIRTIO_NET_F_MQ: device exposes multiple TX/RX queue pairs and
/// the driver may activate up to `max_virtqueue_pairs` of them via
/// the control queue command class 4 (`VIRTIO_NET_CTRL_MQ`,
/// command 0 = `VQ_PAIRS_SET`). Required for SMP TX scaling so
/// each CPU can write to its own ring without contending on the
/// other CPUs' submissions.
const NET_FEATURE_MQ: u64 = 1 << 22;
/// VIRTIO_NET_F_CTRL_VQ: device exposes a control queue that the
/// driver uses to issue runtime configuration commands such as
/// `VQ_PAIRS_SET`. Required when negotiating `NET_FEATURE_MQ`.
const NET_FEATURE_CTRL_VQ: u64 = 1 << 17;
/// VIRTIO_NET_F_RSS: the device steers received frames across its queue
/// pairs by hashing the flow and reading a queue out of a driver-programmed
/// indirection table. What makes a per-CPU queue layout pay: without it
/// every frame arrives on queue zero and reaches its owner's processor
/// only after a cross-core hand-off.
const NET_FEATURE_RSS: u64 = 1 << 60;
/// VIRTIO_NET_F_HASH_REPORT: the device writes the hash it computed into
/// the receive header, so the driver does not have to compute the same
/// number a second time. Costs eight extra header bytes per frame in
/// both directions.
const NET_FEATURE_HASH_REPORT: u64 = 1 << 57;
/// VIRTIO_NET_F_NOTF_COAL: the device can hold a notification back
/// until a packet count or a delay is reached, so a busy queue raises
/// one interrupt per batch instead of one per descriptor. Programmed
/// through the control queue, so it needs `VIRTIO_NET_F_CTRL_VQ`.
const NET_FEATURE_NOTF_COAL: u64 = 1 << 53;
/// VIRTIO_NET_F_VQ_NOTF_COAL: coalescing can be programmed per
/// virtqueue rather than once for every receive and every transmit
/// queue. What a per-CPU queue layout wants, because each pair is
/// driven by its own processor at its own rate.
const NET_FEATURE_VQ_NOTF_COAL: u64 = 1 << 52;
/// Maximum queue pairs the kernel is willing to bring up. Sized so
/// the per-CPU shard count on Apple Silicon (up to 12 cores) fits;
/// devices advertising more pairs are simply capped at this value.
const NET_MAX_QUEUE_PAIRS: u16 = 16;
/// Control-queue command class for `VIRTIO_NET_CTRL_MQ`.
const CTRL_CLASS_MQ: u8 = 4;
/// Control-queue command id for `VQ_PAIRS_SET` under class MQ.
const CTRL_CMD_MQ_VQ_PAIRS_SET: u8 = 0;
/// Control-queue command id for `RSS_CONFIG` under class MQ. It carries
/// the active queue-pair count itself, so a device that steers is
/// configured with this instead of `VQ_PAIRS_SET`.
const CTRL_CMD_MQ_RSS_CONFIG: u8 = 1;
/// `VIRTIO_NET_HASH_TYPE_*`: the flows the device is asked to hash.
///
/// Only the four-tuple types are requested. A frame the device cannot
/// classify goes to `unclassified_queue`, which is queue zero — exactly
/// where the driver's own rule puts a frame with no flow to hash.
const NET_HASH_TYPE_TCPV4: u32 = 1 << 1;
const NET_HASH_TYPE_UDPV4: u32 = 1 << 2;
const NET_HASH_TYPE_TCPV6: u32 = 1 << 4;
const NET_HASH_TYPE_UDPV6: u32 = 1 << 5;
const NET_RSS_HASH_TYPES: u32 =
    NET_HASH_TYPE_TCPV4 | NET_HASH_TYPE_UDPV4 | NET_HASH_TYPE_TCPV6 | NET_HASH_TYPE_UDPV6;
/// `VIRTIO_NET_HASH_REPORT_NONE`: the device classified nothing, so the
/// hash field of the receive header says nothing either.
const NET_HASH_REPORT_NONE: u16 = 0;
/// Control-queue command class for `VIRTIO_NET_CTRL_NOTF_COAL`.
const CTRL_CLASS_NOTF_COAL: u8 = 6;
/// Coalescing command ids under class `VIRTIO_NET_CTRL_NOTF_COAL`.
const CTRL_CMD_NOTF_COAL_TX_SET: u8 = 0;
const CTRL_CMD_NOTF_COAL_RX_SET: u8 = 1;
const CTRL_CMD_NOTF_COAL_VQ_SET: u8 = 2;
/// Pre-submission ack sentinel; the device replaces this with
/// `CTRL_ACK_OK` (0) on success or `CTRL_ACK_FAIL` (1) on error.
const CTRL_ACK_PENDING: u8 = 0xff;
/// Device-side success ack on the control queue.
const CTRL_ACK_OK: u8 = 0;
/// Bytes the `VQ_PAIRS_SET` payload occupies: one le16 pair count.
const CTRL_MQ_PAIRS_PAYLOAD_BYTES: usize = 2;
/// Bytes a `NOTF_COAL_TX_SET` / `NOTF_COAL_RX_SET` payload occupies:
/// `le32 max_packets` then `le32 max_usecs`.
const CTRL_NOTF_COAL_PAYLOAD_BYTES: usize = 8;
/// Bytes a `NOTF_COAL_VQ_SET` payload occupies: `le16 vqn`, `le16`
/// reserved, then the same pair of le32 fields.
const CTRL_NOTF_COAL_VQ_PAYLOAD_BYTES: usize = 12;
/// Bytes a `RSS_CONFIG` payload occupies: `struct virtio_net_rss_config`
/// — hash types, table mask, unclassified queue, the table itself, the
/// transmit queue count, and the key with its length byte.
const CTRL_RSS_CONFIG_PAYLOAD_BYTES: usize =
    4 + 2 + 2 + 2 * RSS_INDIRECTION_ENTRIES + 2 + 1 + RSS_KEY_BYTES;
/// Maximum command payload size the control queue scratch buffer is
/// sized for, plus the two-byte class/command prefix every command
/// carries.
const CTRL_CMD_MAX_BYTES: usize = 2 + CTRL_RSS_CONFIG_PAYLOAD_BYTES;
/// The scratch buffer is sized once at bring-up and shared by every
/// control command, so a command that outgrew it would assert at
/// runtime on a path only real hardware reaches. Checking it here means
/// a new command with a longer payload fails the build instead.
const _: () = {
    assert!(CTRL_CMD_MAX_BYTES >= 2 + CTRL_MQ_PAIRS_PAYLOAD_BYTES);
    assert!(CTRL_CMD_MAX_BYTES >= 2 + CTRL_NOTF_COAL_PAYLOAD_BYTES);
    assert!(CTRL_CMD_MAX_BYTES >= 2 + CTRL_NOTF_COAL_VQ_PAYLOAD_BYTES);
    assert!(CTRL_CMD_MAX_BYTES >= 2 + CTRL_RSS_CONFIG_PAYLOAD_BYTES);
    // The device masks the hash to an indirection-table slot, so the
    // table length it is told about has to be a power of two.
    assert!(RSS_INDIRECTION_ENTRIES.is_power_of_two());
};

/// Frames a queue may accumulate before the device raises its
/// notification.
///
/// Small enough that a latency-sensitive exchange still gets its
/// interrupt from the delay bound below rather than waiting for a
/// batch that will never fill, and large enough that a saturated queue
/// raises one interrupt per receive batch instead of one per frame.
const NET_NOTF_COAL_MAX_PACKETS: u32 = 8;
/// Microseconds a queue may hold a notification back before raising it
/// even though the packet count was never reached.
const NET_NOTF_COAL_MAX_USECS: u32 = 50;

/// Bytes of `struct virtio_net_hdr_v1_hash`: the ordinary header plus
/// the reported hash, its report type, and two bytes of padding. Both
/// directions carry it once `VIRTIO_NET_F_HASH_REPORT` is negotiated.
const HASH_REPORT_HEADER_BYTES: usize = size_of::<VirtioNetHeader>() + 8;

/// virtqueue index of a queue pair's receive ring.
///
/// virtio-net lays its queues out as RX0, TX0, RX1, TX1, ... followed by
/// the control queue, and three call sites depend on that ordering, so
/// it is spelled once here.
const fn rx_queue_index(pair_idx: u16) -> u16 {
    pair_idx * 2
}

/// virtqueue index of a queue pair's transmit ring.
const fn tx_queue_index(pair_idx: u16) -> u16 {
    pair_idx * 2 + 1
}

/// virtqueue index of the control queue, which follows every pair the
/// *device* advertises rather than every pair the driver brought up.
const fn control_queue_index(device_max_pairs: u16) -> u16 {
    device_max_pairs * 2
}

/// The receive queue RSS indirection slot `slot` names while pairs
/// `0..live` of the `brought_up` pairs are live.
///
/// The slot's pair with every pair live, folded onto the live prefix:
/// a slot whose pair is live keeps it, so a change of the live count
/// moves only the flows of the pairs that stopped or started being live.
/// The kernel folds a shard onto a live pair by the same rule, which is
/// what keeps a steered frame on the pair whose pump serves its shard.
const fn rss_live_queue(slot: usize, brought_up: usize, live: usize) -> usize {
    rss_indirection_entry(rss_indirection_entry(slot, brought_up), live)
}

/// How long a queue may hold a notification back.
///
/// Both bounds apply at once: whichever of the packet count and the
/// delay is reached first releases the notification, so a saturated
/// queue coalesces by count and an idle one is still bounded by time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CoalescingBudget {
    max_packets: u32,
    max_usecs: u32,
}

impl CoalescingBudget {
    /// `struct virtio_net_ctrl_coal`: the payload of a device-wide
    /// `NOTF_COAL_RX_SET` / `NOTF_COAL_TX_SET`.
    fn encode(self) -> [u8; CTRL_NOTF_COAL_PAYLOAD_BYTES] {
        let mut payload = [0; CTRL_NOTF_COAL_PAYLOAD_BYTES];
        payload[..4].copy_from_slice(&self.max_packets.to_le_bytes());
        payload[4..].copy_from_slice(&self.max_usecs.to_le_bytes());
        payload
    }

    /// `struct virtio_net_ctrl_coal_vq`: the same budget addressed to
    /// one virtqueue, which is what a per-CPU queue layout programs.
    fn encode_for_queue(self, queue: u16) -> [u8; CTRL_NOTF_COAL_VQ_PAYLOAD_BYTES] {
        let mut payload = [0; CTRL_NOTF_COAL_VQ_PAYLOAD_BYTES];
        payload[..2].copy_from_slice(&queue.to_le_bytes());
        // Bytes 2..4 are the reserved half of the header and stay zero.
        payload[4..].copy_from_slice(&self.encode());
        payload
    }
}

/// The most queue pairs a virtio-net device may activate.
///
/// The kernel runs one packet pump per pair, pinned to the processor
/// the pair's interrupts reach, so the budget is the machine's
/// processor count: a pair activated past it would collect completions
/// nobody is parked on. The bound is a type so a constructor cannot
/// take "as many as the device offers" by accident — and a machine
/// with no processors brings up no device, which the non-zero
/// representation makes unsayable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct QueuePairBudget(NonZeroU16);

impl QueuePairBudget {
    /// The budget a machine with `processor_count` processors gives a
    /// device.
    ///
    /// A count past what a pair index can name saturates rather than
    /// failing: the driver caps at `NET_MAX_QUEUE_PAIRS` long before
    /// the bound matters.
    pub fn new(processor_count: usize) -> Self {
        let pairs = u16::try_from(processor_count).unwrap_or(u16::MAX);
        Self(NonZeroU16::new(pairs).unwrap_or_else(|| {
            panic!("a machine with zero processors brings up no network device")
        }))
    }

    /// The most queue pairs the device may activate.
    pub const fn get(self) -> u16 {
        self.0.get()
    }
}

/// The queue pairs an interrupt found completions on.
///
/// A bitmask rather than a list because the caller is an interrupt
/// handler: no allocation, no iteration over pairs that did nothing,
/// and `NET_MAX_QUEUE_PAIRS` pairs fit a `u16` exactly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueuePairProgress(u16);

impl QueuePairProgress {
    pub const fn none() -> Self {
        Self(0)
    }

    fn record(&mut self, pair_idx: usize) {
        assert!(
            pair_idx < usize::from(NET_MAX_QUEUE_PAIRS),
            "queue pair {pair_idx} is outside the maximum this driver brings up"
        );
        self.0 |= 1 << pair_idx;
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The pairs with completions waiting, in index order.
    pub fn iter(self) -> impl Iterator<Item = usize> {
        (0..usize::from(NET_MAX_QUEUE_PAIRS)).filter(move |idx| self.0 & (1 << idx) != 0)
    }
}

/// What a device does about notification coalescing, as negotiated.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NotificationCoalescing {
    /// `VIRTIO_NET_F_NOTF_COAL`: one budget for every receive queue and
    /// one for every transmit queue.
    pub device_wide: bool,
    /// `VIRTIO_NET_F_VQ_NOTF_COAL`: a budget per virtqueue.
    pub per_queue: bool,
}

impl NotificationCoalescing {
    /// Whether the device coalesces at all.
    pub const fn enabled(self) -> bool {
        self.device_wide
    }
}

/// Checksum-offload metadata for one transmit frame: the device
/// finishes the one's-complement sum from byte `start` of the frame and
/// stores the complemented result at `start + offset`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxChecksumMeta {
    pub start: u16,
    pub offset: u16,
}

impl From<helios_netstack::TxChecksum> for TxChecksumMeta {
    fn from(checksum: helios_netstack::TxChecksum) -> Self {
        Self {
            start: checksum.start,
            offset: checksum.offset,
        }
    }
}

impl From<helios_netstack::TxSegmentation> for TxGsoMeta {
    fn from(segmentation: helios_netstack::TxSegmentation) -> Self {
        Self {
            ipv6: segmentation.ipv6,
            hdr_len: segmentation.header_len,
            mss: segmentation.segment_bytes,
            ecn: segmentation.ecn,
        }
    }
}

/// VIRTIO_NET_HDR_F_NEEDS_CSUM: csum_start/csum_offset are valid.
const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
/// VIRTIO_NET_HDR_F_DATA_VALID: the device validated the frame's
/// transport checksum. Never set together with NEEDS_CSUM.
const VIRTIO_NET_HDR_F_DATA_VALID: u8 = 2;
const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
const VIRTIO_NET_HDR_GSO_UDP: u8 = 3;
const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;
/// VIRTIO_NET_HDR_GSO_ECN rides on the segmentation type as a flag.
const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;

/// TCP segmentation-offload metadata for one oversized transmit frame:
/// the device splits it into `mss`-payload segments, replicating the
/// `hdr_len`-byte header prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxGsoMeta {
    pub ipv6: bool,
    pub hdr_len: u16,
    pub mss: u16,
    /// The header template carries CWR, so the segments are ECN-capable
    /// and the device is told through `VIRTIO_NET_HDR_GSO_ECN`. Only
    /// meaningful with VIRTIO_NET_F_HOST_ECN negotiated.
    pub ecn: bool,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioNetHeader {
    flags: u8,
    gso_type: u8,
    hdr_len: u16,
    gso_size: u16,
    csum_start: u16,
    csum_offset: u16,
    num_buffers: u16,
}

/// The virtio-net header the device wrote in front of a received frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RxHeader {
    flags: u8,
    gso_type: u8,
    gso_size: u16,
    csum_start: u16,
    csum_offset: u16,
    /// Buffers this frame occupies, valid only with
    /// `VIRTIO_NET_F_MRG_RXBUF`.
    num_buffers: u16,
    /// The flow hash the device computed, valid only with
    /// `VIRTIO_NET_F_HASH_REPORT` and only when `hash_report` says the
    /// device classified the frame.
    hash_value: u32,
    hash_report: u16,
}

impl RxHeader {
    /// Reads the header. Every field is little-endian, and the eight
    /// trailing hash bytes exist only under `VIRTIO_NET_F_HASH_REPORT`,
    /// which is what `header_len` records.
    fn parse(bytes: &[u8], header_len: usize) -> Self {
        assert!(
            header_len >= size_of::<VirtioNetHeader>() && bytes.len() >= header_len,
            "virtio net receive header is shorter than the header layout"
        );
        let (hash_value, hash_report) = if header_len >= HASH_REPORT_HEADER_BYTES {
            (
                u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
                u16::from_le_bytes([bytes[16], bytes[17]]),
            )
        } else {
            (0, NET_HASH_REPORT_NONE)
        };
        Self {
            flags: bytes[0],
            gso_type: bytes[1],
            gso_size: u16::from_le_bytes([bytes[4], bytes[5]]),
            csum_start: u16::from_le_bytes([bytes[6], bytes[7]]),
            csum_offset: u16::from_le_bytes([bytes[8], bytes[9]]),
            num_buffers: u16::from_le_bytes([bytes[10], bytes[11]]),
            hash_value,
            hash_report,
        }
    }

    /// The hash the device reported, if it reported one.
    const fn flow_hash(self) -> Option<FlowHash> {
        if self.hash_report == NET_HASH_REPORT_NONE {
            None
        } else {
            Some(FlowHash::new(self.hash_value))
        }
    }

    /// The segmentation type without its ECN flag.
    const fn gso_family(self) -> u8 {
        self.gso_type & !VIRTIO_NET_HDR_GSO_ECN
    }
}

/// The first buffer of a mergeable receive chain: which slot it landed
/// in, where in the available ring it was posted, and how many bytes the
/// device wrote into it.
#[derive(Clone, Copy)]
struct RxChainHead {
    slot: u16,
    position: u64,
    used_len: usize,
}

/// What one attempt to take a frame off a receive ring produced.
enum RxStep {
    /// A valid frame ready to lend to the caller's sink.
    Frame(RxFrame),
    /// A frame taken off the ring and discarded without faulting the
    /// device (for example, one longer than an unnegotiated MTU).
    Dropped,
    /// Nothing ready on the ring, or the reassembly pool is full so the
    /// drain must pause until the stack releases earlier frames.
    Empty,
}

struct NetRxState<T: VirtioTransport> {
    rx_queue: VirtQueue<T>,
    /// Receive slots currently owned by the device, indexed by slot.
    rx_in_device: DescriptorBitSet,
    /// Which receive slot each in-flight descriptor identifier carries.
    ///
    /// Descriptor identifiers are owned by the ring, which hands them out
    /// in its own order, so a slot keeps no permanent identifier: the
    /// mapping is recorded when a buffer is posted and read back when the
    /// device completes it.
    rx_slot_for_token: Box<[u16]>,
    /// Position in the available ring each in-flight descriptor was
    /// posted at, indexed by descriptor identifier.
    ///
    /// A mergeable receive chain is assembled out of consecutively
    /// available buffers, so the tail buffers of a frame must carry the
    /// positions that follow its head. Recording the order the driver
    /// made buffers available is what lets the reassembly check that
    /// assumption instead of trusting whatever the device completes
    /// next.
    rx_post_position: Box<[u64]>,
    /// Position the next posted buffer is stamped with.
    rx_next_post_position: u64,
}

struct RxReturnedSlots {
    slots: SpinMutex<Vec<u16>>,
}

/// The memory one receive buffer's bytes live in, reached as a raw slice
/// because which side may write it is decided by the receive ring, not by
/// a borrow (see [`RxBufferSlot::buffer_ptr`]).
trait RxStorage: Send + Sync + 'static {
    /// The whole buffer.
    fn bytes(&self) -> *mut [u8];
}

/// A receive buffer the device writes: resident device memory.
struct DeviceStorage<B>(B);

impl<B: DmaBuffer> RxStorage for DeviceStorage<B> {
    fn bytes(&self) -> *mut [u8] {
        core::ptr::slice_from_raw_parts_mut(self.0.as_ptr(), self.0.len())
    }
}

/// A buffer only the CPU touches: a reassembly buffer chains are copied
/// into, which is never submitted to the device.
struct HeapStorage(UnsafeCell<Box<[u8]>>);

// SAFETY: access is serialised by the receive state's drain, as for every
// `RxBufferSlot`; see `RxBufferSlot::buffer_ptr`.
unsafe impl Send for HeapStorage {}
// SAFETY: as above.
unsafe impl Sync for HeapStorage {}

impl RxStorage for HeapStorage {
    fn bytes(&self) -> *mut [u8] {
        // SAFETY: `UnsafeCell::get` yields a pointer to the owned `Box`,
        // and `&raw mut` projects through it to the heap slice without
        // ever materialising a reference to the box itself.
        unsafe { &raw mut *(*self.0.get()) }
    }
}

struct RxBufferSlot<S> {
    slot: u16,
    returned: Arc<RxReturnedSlots>,
    buffer: S,
}

/// A receive slot of a queue pair's ring: resident memory the device
/// writes frames into.
type RxRingSlot<T> = RxBufferSlot<DeviceStorage<TransportBuffer<T>>>;

struct RxFrameOwner<S> {
    slot: Arc<RxBufferSlot<S>>,
    range: Range<usize>,
}

/// Contiguous frame buffers that mergeable receive chains are assembled
/// into.
///
/// Allocated once at bring-up and never grown. The pool holds as many
/// maximum-size frame buffers as the receive ring can fill — its byte
/// capacity matches the ring's — so a drain only ever runs out while the
/// stack still holds frames handed to it earlier, and then it stops
/// instead of dropping anything. Devices whose largest possible frame
/// fits one receive slot never build a pool at all.
struct RxReassemblyPool {
    buffers: Box<[Arc<RxBufferSlot<HeapStorage>>]>,
    /// Buffers not currently backing a delivered frame. A buffer returns
    /// here through the same owner drop that recycles receive slots.
    free: Arc<RxReturnedSlots>,
}

impl RxReassemblyPool {
    fn new(count: usize, bytes: usize) -> IoResult<Self> {
        assert!(
            count != 0,
            "a reassembly pool must hold at least one buffer"
        );
        let free = Arc::new(RxReturnedSlots {
            slots: SpinMutex::new(Vec::with_capacity(count)),
        });
        let mut buffers = Vec::with_capacity(count);
        for index in 0..count {
            let slot = u16::try_from(index).map_err(|_| IoError::DeviceFault)?;
            buffers.push(Arc::new(RxBufferSlot {
                slot,
                returned: free.clone(),
                buffer: HeapStorage(UnsafeCell::new(vec![0_u8; bytes].into_boxed_slice())),
            }));
            free.slots.lock().push(slot);
        }
        Ok(Self {
            buffers: buffers.into_boxed_slice(),
            free,
        })
    }

    fn has_free(&self) -> bool {
        !self.free.slots.lock().is_empty()
    }

    fn free_count(&self) -> usize {
        self.free.slots.lock().len()
    }

    /// Checks a buffer out of the pool as the owner of the frame that
    /// will be assembled into it.
    ///
    /// Dropping an `RxFrameOwner` is the pool's only refill, so the
    /// checkout hands back the returner itself rather than a bare
    /// buffer: there is no way to hold a buffer that is out of the free
    /// list without also holding the thing that puts it back. A chain
    /// that fails to assemble drops the owner and the buffer is free
    /// again, exactly as a delivered frame frees it when the stack is
    /// done. A pool refilled only where a frame is built instead loses
    /// one buffer per refused chain, for the life of the device, and
    /// `receive_next_frame` stops the whole queue pair once the last
    /// one is gone.
    ///
    /// The owner starts empty and the assembly sets its range, because
    /// how many bytes the chain came to is not known until it is
    /// copied.
    fn take(&self) -> Option<RxFrameOwner<HeapStorage>> {
        let slot = self.free.slots.lock().pop()?;
        Some(RxFrameOwner {
            slot: self.buffers[usize::from(slot)].clone(),
            range: 0..0,
        })
    }
}

struct NetTxState<T: VirtioTransport> {
    tx_queue: VirtQueue<T>,
    tx_buffers: TransportBuffer<T>,
    tx_buffer_len: usize,
    tx_in_flight: DescriptorBitSet,
    /// Scatter payloads the device is reading in place, indexed by the
    /// descriptor identifier of the chain that points at them.
    ///
    /// A zero-copy submission chains caller-owned bytes by reference
    /// rather than copying them into the slot, so the driver keeps the
    /// refcounted handle for exactly as long as the device owns the
    /// descriptor: taken at submission, dropped when the used ring
    /// returns the identifier. The ring never reissues an identifier
    /// whose chain is still in flight, so one slot per descriptor is
    /// the whole bookkeeping.
    tx_payloads: Box<[Option<Bytes>]>,
    /// Set when a transmit batch stopped because the ring ran out of free
    /// descriptors, and cleared once completions are reclaimed. Tells the
    /// idle-poll path whether reclaiming TX completions must also wake a
    /// waiter parked on the pair's event channel.
    ring_full: bool,
}

impl<T: VirtioTransport> NetQueuePair<T> {
    /// Releases waiters for a completion on this queue pair.
    ///
    /// Foreground operations always observe the wake; the background
    /// packet pump is woken only when no direct foreground waiter is
    /// currently parked on this pair, so a reader parked on its own
    /// processor's pair drains the ring first without the pump running an
    /// extra round ahead of it.
    fn notify_waiters(&self) {
        self.interrupts.notify_all();
        if self.direct_waiters.load(Ordering::SeqCst) == 0 {
            self.background_interrupts.notify_all();
        }
    }

    /// Counts one hardware interrupt for this pair and releases its waiters.
    fn raise_interrupt(&self) {
        self.interrupt_count.fetch_add(1, Ordering::Relaxed);
        self.notify_waiters();
    }

    /// Releases this pair's waiters after a polled ring check observed a
    /// completion without taking a hardware interrupt.
    fn notify_polled_completion(&self) {
        self.notify_waiters();
    }

    /// Wakes this pair's waiters when its receive ring still holds
    /// completions once the drain that held it has let go.
    ///
    /// Called by a receive drain right after it releases the ring. A
    /// drain that was turned away from the held ring parked on this
    /// pair's channel, so completions the holder leaves behind (for
    /// instance when its poll budget ran out, or when the device
    /// published more entries without a new interrupt under
    /// `VIRTIO_RING_F_EVENT_IDX`) still wake waiters. Only the waiters
    /// are released; the pair's interrupt count is the device's own and
    /// is not touched.
    ///
    /// The ring is examined after the release, not before it, so a
    /// completion the device publishes while the holder is letting go
    /// is still seen. A pair some other drainer has entered in between
    /// is left alone: that drainer makes the same check when it lets
    /// go.
    fn sync_rx_cursor(&self, queue: &VirtQueue<T>) {
        self.rx_cursor
            .store(queue.used_cursor_bits(), Ordering::Release);
    }

    fn sync_tx_cursor(&self, queue: &VirtQueue<T>) {
        self.tx_cursor
            .store(queue.used_cursor_bits(), Ordering::Release);
    }

    fn wake_for_rx_backlog(&self) {
        let backlog = self
            .rx_state
            .try_lock()
            .is_some_and(|state| state.rx_queue.has_pending_used());
        if backlog {
            self.notify_waiters();
        }
    }

    /// Whether either ring of this pair has — or may have — a
    /// completion nobody has taken yet.
    ///
    /// An interrupt handler must not spin on a ring lock. When another
    /// processor holds `rx_state` or `tx_state`, this pair cannot be
    /// proven idle — a completion may have landed after the holder's
    /// last empty pop — so lock contention is treated as possibly
    /// pending. Raising an extra wake costs one empty poll, whereas
    /// reporting a contended pair as idle can drop the wake for its
    /// processor.
    fn has_pending_completions(&self) -> bool {
        let receive = self
            .rx_state
            .try_lock()
            .is_none_or(|state| state.rx_queue.has_pending_used());
        if receive {
            return true;
        }
        self.tx_state
            .try_lock()
            .is_none_or(|state| state.tx_queue.has_pending_used())
    }
}

/// One TX/RX queue pair as exposed by VIRTIO_NET_F_MQ. Each pair
/// owns its own pair of `VirtQueue`s, RX buffer slab, and TX buffer
/// slab so submissions on different CPUs do not contend on the same
/// SpinMutex / async lock.
struct NetQueuePair<T: VirtioTransport> {
    /// Interrupts raised for this pair alone.
    ///
    /// The distribution across pairs is the evidence that steering
    /// works: with per-queue vectors each of these is incremented on the
    /// processor that drains the pair, so the counts spread instead of
    /// piling on whichever processor owns a single vector.
    interrupt_count: AtomicU64,
    /// The processor this pair's completions are for, as a
    /// [`ProcessorId`]: pair `i` starts on processor `i`, the layout
    /// every backend binds at bring-up, and
    /// [`VirtioNetDevice::steer_pair`] moves it. A transport with one
    /// interrupt line wakes this processor for the pair; a transport
    /// with per-pair messages retargets the message alongside.
    ///
    /// Written only by `steer_pair`, whose caller serialises it; read
    /// from interrupt context on any processor.
    interrupt_owner: AtomicU16,
    /// Times receive on this queue pair had to pause because every
    /// reassembly buffer was checked out.
    rx_pool_stalls: AtomicU64,
    /// Received frames dropped on this queue pair because they exceeded
    /// `max_receive_frame_len` without violating a device-promised limit.
    rx_length_errors: AtomicU64,
    /// Progress on this pair alone for foreground operations.
    ///
    /// A per-CPU queue layout wants a per-queue wake: a waiter whose
    /// socket lives on shard 3 has nothing to learn from pair 0's
    /// completion, and waking it costs the same as waking the task that
    /// did make progress.
    interrupts: Notify,
    /// Progress on this pair for its background packet pump, signalled
    /// whenever a completion arrives with no direct foreground waiter
    /// currently parked on this pair.
    background_interrupts: Notify,
    /// Number of direct foreground waiters currently parked on this pair
    /// that will drain the ring ahead of the background packet pump.
    direct_waiters: AtomicUsize,
    /// Read-only view of the RX queue's resident DMA used ring and its last
    /// synced driver cursor + interrupt-suppression bits for lock-free idle
    /// polling in [`VirtioNetDevice::poll_pair_completions`].
    rx_view: UsedRingView,
    rx_cursor: AtomicU32,
    rx_state: SpinMutex<NetRxState<T>>,
    rx_returned: Arc<RxReturnedSlots>,
    rx_slots: Box<[Arc<RxRingSlot<T>>]>,
    /// Present only when a frame can span more than one receive slot.
    rx_reassembly: Option<RxReassemblyPool>,
    /// Read-only view of the TX queue's resident DMA used ring and its last
    /// synced driver cursor + interrupt-suppression bits for lock-free idle
    /// polling in [`VirtioNetDevice::poll_pair_completions`].
    tx_view: UsedRingView,
    tx_cursor: AtomicU32,
    tx_state: SpinMutex<NetTxState<T>>,
}

// SAFETY: `T: VirtioTransport` is `Send + Sync + 'static`, `rx_state` and
// `tx_state` are protected by their own mutexes, and `rx_returned`,
// `rx_slots`, and `rx_reassembly` share only `Send + Sync` buffers under
// ring-ownership discipline.
unsafe impl<T: VirtioTransport> Send for NetQueuePair<T> {}
// SAFETY: as above; every mutable field is guarded by `SpinMutex`, or
// uses atomics (`interrupt_count`, `interrupt_owner`, `rx_pool_stalls`,
// `rx_length_errors`, `direct_waiters`) and `Notify`.
unsafe impl<T: VirtioTransport> Sync for NetQueuePair<T> {}

/// RAII registration for a direct foreground waiter parked on a queue pair.
///
/// If the waiter is dropped before the device event resolves (timeout,
/// cancellation, or wake from another branch) and it was the last direct
/// waiter on the pair while completions are pending, it wakes the pair's
/// background channel so nothing sits undrained on the ring.
struct DirectWaiterGuard<'a, T: VirtioTransport> {
    pair: &'a NetQueuePair<T>,
    resolved: bool,
}

impl<T: VirtioTransport> DirectWaiterGuard<'_, T> {
    fn mark_resolved(&mut self) {
        self.resolved = true;
    }
}

impl<T: VirtioTransport> Drop for DirectWaiterGuard<'_, T> {
    fn drop(&mut self) {
        let previous = self.pair.direct_waiters.fetch_sub(1, Ordering::SeqCst);
        if previous == 1 && !self.resolved && self.pair.has_pending_completions() {
            self.pair.background_interrupts.notify_all();
        }
    }
}

struct DescriptorBitSet {
    words: [usize; DESCRIPTOR_BITSET_WORDS],
    bits: usize,
}

pub struct VirtioNetDevice<T: VirtioTransport> {
    pub(crate) transport: T,
    /// One entry per `VIRTIO_NET_F_MQ` queue pair. Single-queue
    /// devices (and devices that did not negotiate MQ) carry a
    /// single pair so the rest of the implementation does not need
    /// a `Option` branch on every code path.
    queue_pairs: Box<[CachePadded<NetQueuePair<T>>]>,
    /// Control queue used to issue runtime commands such as
    /// `VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET`. `None` when the device
    /// did not negotiate `VIRTIO_NET_F_CTRL_VQ` (unconditionally
    /// the case for single-queue paths).
    control: Option<SpinMutex<NetControlState<T>>>,
    rx_buffer_len: usize,
    /// Progress that belongs to no single pair: a configuration change,
    /// and the control queue's own completions.
    interrupts: Notify,
    features: NegotiatedFeatures,
    mac_address: [u8; 6],
    max_frame_len: usize,
    /// Largest frame the device may deliver. Equal to `max_frame_len`
    /// unless receive segmentation offload is negotiated, in which case
    /// the device may coalesce several wire segments into one frame.
    max_receive_frame_len: usize,
    /// Whether the device promised not to exceed `max_receive_frame_len`:
    /// true when receive segmentation offload caps frames at
    /// `MAX_LARGE_RECEIVE_FRAME_BYTES` or when `VIRTIO_NET_F_MTU` was
    /// negotiated with a nonzero MTU. False when the limit comes only
    /// from the driver's `DEFAULT_IP_MTU` fallback, where a longer frame
    /// is dropped and counted as a length error rather than a device
    /// fault.
    receive_limit_promised: bool,
    header_len: usize,
    /// VIRTIO_NET_F_CSUM was negotiated: frames may carry partial
    /// checksums for the device to finish.
    tx_checksum_negotiated: bool,
    /// VIRTIO_NET_F_HOST_TSO4/6 negotiated for the given families: the
    /// driver may submit oversized TCP segments for device segmentation.
    tso_v4_negotiated: bool,
    tso_v6_negotiated: bool,
    /// VIRTIO_NET_F_HOST_ECN was negotiated: an oversized frame may
    /// carry `VIRTIO_NET_HDR_GSO_ECN`.
    tso_ecn_negotiated: bool,
    /// VIRTIO_NET_F_GUEST_CSUM was negotiated: the device reports per
    /// frame whether it validated the transport checksum or left it
    /// partial.
    guest_checksum_negotiated: bool,
    /// VIRTIO_NET_F_MRG_RXBUF was negotiated: a received frame may span
    /// several receive buffers and the header's `num_buffers` says how
    /// many.
    mergeable_rx_buffers: bool,
    /// VIRTIO_NET_F_GUEST_TSO4/6 and _GUEST_UFO: the device may deliver
    /// frames it coalesced out of several wire segments.
    guest_tso_v4_negotiated: bool,
    guest_tso_v6_negotiated: bool,
    guest_ufo_negotiated: bool,
    /// VIRTIO_NET_F_STATUS was negotiated: the configuration space
    /// carries a link status the driver re-reads on configuration
    /// change.
    status_negotiated: bool,
    /// Last link state read out of the configuration space. Devices
    /// without VIRTIO_NET_F_STATUS are always up.
    link_up: AtomicBool,
    /// The receive-side scaling limits the device reported, present
    /// only when `VIRTIO_NET_F_RSS` was negotiated *and* the device can
    /// hold the table and key this driver's demux is defined in terms
    /// of. A device that cannot is left unsteered rather than
    /// half-programmed: a wrong table would put a flow on a queue whose
    /// processor does not own the socket, which is worse than the hop.
    rss: Option<RssLimits>,
    /// The queue-pair count the device advertised at bring-up, which
    /// placed the control queue at `2 * max_pairs`. Re-read after a reset
    /// and compared, because a device that advertises another count has
    /// its control queue somewhere else.
    max_pairs: u16,
    /// How many of `queue_pairs`, from the first, the device has been
    /// told are live: every pair at bring-up, then whatever
    /// [`Self::set_active_queue_pairs`] last set. A reset device is told
    /// this count again, not the bring-up one.
    ///
    /// Written by bring-up and by `set_active_queue_pairs`, whose
    /// caller serialises it against itself and against a reset.
    active_pairs: AtomicU16,
    /// Set once a restore command timed out and the device is lost.
    lost: Lost,
}

/// Why a control-queue command did not come back acknowledged.
#[derive(Debug)]
enum ControlError {
    /// The caller's deadline passed with the command still the device's.
    TimedOut,
    /// The queue refused the command or the device nacked it.
    Device(IoError),
}

impl From<IoError> for ControlError {
    fn from(error: IoError) -> Self {
        Self::Device(error)
    }
}

impl ControlError {
    /// The error of a command that was run with a deadline that never
    /// passes.
    fn without_deadline(self) -> IoError {
        match self {
            Self::Device(error) => error,
            Self::TimedOut => unreachable!("a deadline that never passes did not pass"),
        }
    }
}

/// Control queue state: a single descriptor pair (header bytes
/// in, ack byte out). Each command serialises through `SpinMutex`
/// so the rare control-plane traffic does not race with the
/// per-CPU TX submission paths.
struct NetControlState<T: VirtioTransport> {
    queue: VirtQueue<T>,
    /// Scratch buffer for the next command's header + body bytes.
    /// Sized once at init to fit the largest fixed-shape command
    /// helios sends (currently `VQ_PAIRS_SET`, 4 bytes).
    cmd_buffer: TransportBuffer<T>,
    ack_buffer: TransportBuffer<T>,
}

pub use helios_netstack::{RxDrain, RxFrame};

// SAFETY: each `NetQueuePair`'s RX/TX state is independently
// synchronised by its own async / spin lock; `control` follows the
// same single-mutex discipline as the legacy single-queue
// `tx_state`. Crossing pair boundaries always happens via Box-slice
// indexing (no aliasing) so the device as a whole is `Sync`.
unsafe impl<T: VirtioTransport> Sync for VirtioNetDevice<T> {}

impl<S: RxStorage> AsRef<[u8]> for RxFrameOwner<S> {
    fn as_ref(&self) -> &[u8] {
        &self.slot.buffer()[self.range.clone()]
    }
}

impl<S> Drop for RxFrameOwner<S> {
    fn drop(&mut self) {
        self.slot.returned.slots.lock().push(self.slot.slot);
    }
}

impl<S: RxStorage> RxBufferSlot<S> {
    fn buffer(&self) -> &[u8] {
        // SAFETY: the storage names its whole buffer for as long as the
        // slot lives, and the caller reads it only while the slot belongs
        // to the driver (see `buffer_ptr`).
        unsafe { &*self.buffer.bytes() }
    }

    /// The receive buffer as a raw slice.
    ///
    /// Which of the driver and the device may write to a receive
    /// buffer is decided by the receive ring, not by the borrow
    /// checker: a slot belongs to the driver from the moment the used
    /// ring returns it until the driver makes it available again, and
    /// to the device in between. The slot is shared as `Arc` for
    /// exactly that reason, so there is never a `&mut RxBufferSlot` to
    /// hand out and the buffer is handed over raw instead. Callers
    /// build the mutable reference themselves and write down which
    /// half of that alternation they are in.
    fn buffer_ptr(&self) -> *mut [u8] {
        self.buffer.bytes()
    }
}

/// A virtio feature word, printed the way the specification numbers
/// its bits.
struct FeatureWord(u64);

impl core::fmt::Debug for FeatureWord {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{:#018x}", self.0)
    }
}

impl<T: VirtioTransport> VirtioNetDevice<T> {
    /// Brings the device up, activating at most `pair_budget` queue
    /// pairs no matter how many the device advertises.
    ///
    /// The budget is the machine's processor count because each pair is
    /// drained by the one packet pump that processor runs: a pair past
    /// it would be programmed on the device — the control queue tells
    /// it the count — while its completions had no listener, which is
    /// the stall #381's review caught.
    pub fn new(transport: T, pair_budget: QueuePairBudget) -> IoResult<Self> {
        let device = Self::build(transport, pair_budget)?;

        // Activate every queue pair on the device side. The device
        // ships with a single pair active by default; without this
        // command extra RX queues we just allocated would not
        // receive traffic. A steering device is told the same count
        // inside its RSS configuration instead, which is the command
        // that also hands it the table and the key.
        //
        // Coalescing follows, because the per-virtqueue form addresses
        // queues by index and a pair the device has not been told to
        // activate has no budget to set.
        device
            .program_control(&mut || false)
            .map_err(ControlError::without_deadline)?;
        device.log_online();
        Ok(device)
    }

    /// Reports the device-class facts and the live pair count.
    ///
    /// The negotiated set is the only record of what the host packet
    /// path was actually able to offer: a slirp-backed device negotiates
    /// neither multiqueue nor segmentation offload, so a measurement
    /// taken against it exercises none of the driver's offload paths.
    /// Logging it at bring-up puts the feature set of every run into the
    /// boot log, where a benchmark lane can record which backend it
    /// really measured. The ring bits are already on the `virtio
    /// features negotiated` line this device emitted, so only the
    /// device-class facts are repeated here.
    ///
    /// The line is emitted again every time the live pair count changes,
    /// so a run whose processors went offline and online records the
    /// count it had after each change: `queue_pairs` is the live count,
    /// `brought_up_pairs` the pairs whose rings exist.
    fn log_online(&self) {
        let features = self.features;
        tracing::info!(
            queue_pairs = self.active_queue_pair_count(),
            brought_up_pairs = self.queue_pair_count(),
            csum = self.tx_checksum_negotiated,
            host_tso4 = self.tso_v4_negotiated,
            host_tso6 = self.tso_v6_negotiated,
            host_ecn = self.tso_ecn_negotiated,
            guest_csum = self.guest_checksum_negotiated,
            guest_tso4 = self.guest_tso_v4_negotiated,
            guest_tso6 = self.guest_tso_v6_negotiated,
            guest_ecn = features.device(NET_FEATURE_GUEST_ECN),
            guest_ufo = self.guest_ufo_negotiated,
            mrg_rxbuf = self.mergeable_rx_buffers,
            mq = features.device(NET_FEATURE_MQ),
            ctrl_vq = features.device(NET_FEATURE_CTRL_VQ),
            rss = self.steers_receives(),
            hash_report = features.device(NET_FEATURE_HASH_REPORT),
            notf_coal = features.device(NET_FEATURE_NOTF_COAL),
            vq_notf_coal = features.device(NET_FEATURE_VQ_NOTF_COAL),
            notf_coal_max_packets = NET_NOTF_COAL_MAX_PACKETS,
            notf_coal_max_usecs = NET_NOTF_COAL_MAX_USECS,
            status = self.status_negotiated,
            link_up = self.link_up.load(Ordering::Relaxed),
            max_frame_len = self.max_frame_len,
            max_receive_frame_len = self.max_receive_frame_len,
            rx_buffer_len = self.rx_buffer_len,
            "virtio-net online"
        );
    }

    /// Negotiates, programs every queue and sets `DRIVER_OK`, leaving
    /// the control-queue commands (the live queue count, receive
    /// steering and notification coalescing) to
    /// [`Self::program_control`].
    fn build(transport: T, pair_budget: QueuePairBudget) -> IoResult<Self> {
        if transport.device_type() != DeviceType::Network {
            return Err(IoError::Unsupported);
        }

        // The device's own offer, kept so bring-up can report what was
        // on the table next to what the driver took.
        let offered_features = core::cell::Cell::new(0_u64);
        let features = negotiate_with(&transport, |offered| {
            offered_features.set(offered);
            // Only ask for MQ together with CTRL_VQ — without the
            // control queue there is no way to enable additional pairs
            // beyond the default single pair.
            let mq_supported = offered & NET_FEATURE_MQ != 0 && offered & NET_FEATURE_CTRL_VQ != 0;
            let mq_mask = if mq_supported {
                NET_FEATURE_MQ | NET_FEATURE_CTRL_VQ
            } else {
                0
            };
            // HOST_TSO requires CSUM; only ask for segmentation when both
            // the device offers TSO and checksum is available.
            let tso_supported = offered & NET_FEATURE_CSUM != 0
                && offered & (NET_FEATURE_HOST_TSO4 | NET_FEATURE_HOST_TSO6) != 0;
            let tso_mask = if tso_supported {
                let families = offered & (NET_FEATURE_HOST_TSO4 | NET_FEATURE_HOST_TSO6);
                families | (offered & NET_FEATURE_HOST_ECN)
            } else {
                0
            };
            // Receive offloads. GUEST_CSUM stands on its own: it lets the
            // device tell the stack, per frame, that the transport
            // checksum is already accounted for. The receive
            // segmentation bits all depend on it, and additionally need
            // buffers that can hold a coalesced frame — either 64 KiB
            // each or mergeable buffers (virtio 1.2 §5.1.6.3.1). helios
            // pairs them with MRG_RXBUF and page-granular buffers, so
            // they are asked for only when the device offers merging
            // too. ECN is a modifier on a segmentation type, so it is
            // only meaningful once one of the TSO families is in.
            let guest_csum_mask = offered & NET_FEATURE_GUEST_CSUM;
            let mrg_mask = offered & NET_FEATURE_MRG_RXBUF;
            let guest_gso_mask = if guest_csum_mask != 0 && mrg_mask != 0 {
                let families = offered
                    & (NET_FEATURE_GUEST_TSO4 | NET_FEATURE_GUEST_TSO6 | NET_FEATURE_GUEST_UFO);
                let tcp_families = families & (NET_FEATURE_GUEST_TSO4 | NET_FEATURE_GUEST_TSO6);
                let ecn_mask = if tcp_families != 0 {
                    offered & NET_FEATURE_GUEST_ECN
                } else {
                    0
                };
                families | ecn_mask
            } else {
                0
            };
            // Receive-side scaling is what makes the per-CPU queue
            // layout pay, but only together with multiqueue: on a
            // single-pair device there is nothing to steer to. The
            // hash report rides along so the driver reads the number
            // the device already computed instead of computing it
            // again; both are programmed over the control queue.
            let rss_mask = if mq_supported && offered & NET_FEATURE_RSS != 0 {
                NET_FEATURE_RSS | (offered & NET_FEATURE_HASH_REPORT)
            } else {
                0
            };
            // Notification coalescing is programmed over the control
            // queue, so it is only worth asking for when the control
            // queue itself is in. The per-virtqueue form is a strict
            // refinement of the device-wide one and the spec has the
            // driver take both.
            let coalescing_mask = if offered & NET_FEATURE_CTRL_VQ != 0 {
                let device_wide = offered & NET_FEATURE_NOTF_COAL;
                let per_queue = if device_wide != 0 {
                    offered & NET_FEATURE_VQ_NOTF_COAL
                } else {
                    0
                };
                let ctrl_vq = if device_wide != 0 {
                    NET_FEATURE_CTRL_VQ
                } else {
                    0
                };
                device_wide | per_queue | ctrl_vq
            } else {
                0
            };
            RING_FEATURES
                | NET_FEATURE_CSUM
                | NET_FEATURE_MAC
                | NET_FEATURE_STATUS
                | NET_FEATURE_MTU
                | mq_mask
                | tso_mask
                | guest_csum_mask
                | mrg_mask
                | guest_gso_mask
                | coalescing_mask
                | rss_mask
        })?;

        let mac_address = read_mac_address(&transport);
        let WireConfig {
            max_frame_len,
            mtu_negotiated,
            rss,
        } = read_wire_config(&transport, features).ok_or(IoError::DeviceFault)?;
        if features.device(NET_FEATURE_RSS) && rss.is_none() {
            tracing::warn!(
                "virtio-net offered RSS but cannot hold a {RSS_INDIRECTION_ENTRIES}-entry table with a {RSS_KEY_BYTES}-byte key over the four-tuple hash types; receives stay unsteered"
            );
        }
        // `VIRTIO_NET_F_HASH_REPORT` lengthens the header in both
        // directions, so it is one number every buffer size derives
        // from rather than a per-path branch.
        let header_len = if features.device(NET_FEATURE_HASH_REPORT) {
            HASH_REPORT_HEADER_BYTES
        } else {
            size_of::<VirtioNetHeader>()
        };
        let mergeable_rx_buffers = features.device(NET_FEATURE_MRG_RXBUF);
        let guest_tso_v4_negotiated = features.device(NET_FEATURE_GUEST_TSO4);
        let guest_tso_v6_negotiated = features.device(NET_FEATURE_GUEST_TSO6);
        let guest_ufo_negotiated = features.device(NET_FEATURE_GUEST_UFO);
        let large_receive =
            guest_tso_v4_negotiated || guest_tso_v6_negotiated || guest_ufo_negotiated;
        let max_receive_frame_len = if large_receive {
            MAX_LARGE_RECEIVE_FRAME_BYTES
        } else {
            max_frame_len
        };
        let receive_limit_promised = large_receive || mtu_negotiated;
        // Receive slots are page-granular. Mergeable buffers make one
        // page the whole slot: a frame larger than a page arrives as a
        // chain. Without merging the device has no way to split a frame,
        // so the slot has to hold the largest one whole.
        let rx_buffer_len = if mergeable_rx_buffers {
            RX_PAGE_BYTES
        } else {
            header_len
                .checked_add(max_receive_frame_len)
                .ok_or(IoError::DeviceFault)?
                .next_multiple_of(RX_PAGE_BYTES)
        };
        let tx_buffer_len = header_len
            .checked_add(max_frame_len)
            .ok_or(IoError::DeviceFault)?;

        // The most pairs worth bringing up. `max_virtqueue_pairs` is a
        // ceiling the device advertises, not a promise that every pair
        // below it is present and usable: a device whose host packet
        // path offers fewer queues than the configuration space
        // advertises reports queue size zero for the pairs it does not
        // have, and the spec has the driver use the ones it finds and
        // tell the device the number over the control queue.
        let advertised_pairs = if features.device(NET_FEATURE_MQ) {
            read_max_virtqueue_pairs(&transport).clamp(1, NET_MAX_QUEUE_PAIRS)
        } else {
            1
        };
        // One bound tighter still: the kernel runs one packet pump per
        // pair, pinned to the processor that owns it, so a pair past
        // the processor count would be activated on the device and
        // never drained. The budget the backend handed in is what
        // keeps the activated set inside the pumped set.
        let pair_count = advertised_pairs.min(pair_budget.get());

        // One record, before the first queue is programmed, holding
        // everything a bring-up failure is diagnosed from: what the
        // device offered, what the driver took, the queue layout the
        // class configuration implies, the count the transport itself
        // reports, and the size the device gives at every index that
        // layout covers. A device whose `num_queues` disagrees with
        // `2 * max_virtqueue_pairs + 1` is about to be programmed for
        // queues it does not have, and nothing else in the boot log
        // would say so.
        let probed_queues = usize::from(pair_count) * 2 + 1;
        let mut queue_sizes = [0_u16; NET_MAX_QUEUE_PAIRS as usize * 2 + 1];
        for (index, size) in queue_sizes[..probed_queues].iter_mut().enumerate() {
            *size = transport.queue_max_size(index as u16);
        }
        tracing::info!(
            offered = ?FeatureWord(offered_features.get()),
            accepted = ?FeatureWord(features.bits()),
            max_virtqueue_pairs = advertised_pairs,
            pair_budget = pair_budget.get(),
            queue_pairs = pair_count,
            presented_queues = ?transport.presented_queue_count(),
            queue_sizes = ?&queue_sizes[..probed_queues],
            "virtio-net bring-up"
        );

        let mut queue_pairs: Vec<CachePadded<NetQueuePair<T>>> =
            Vec::with_capacity(usize::from(pair_count));
        for pair_idx in 0..pair_count {
            let rx_queue_index = rx_queue_index(pair_idx);
            let tx_queue_index = tx_queue_index(pair_idx);
            let rx_queue_size = transport.queue_max_size(rx_queue_index).min(NET_QUEUE_SIZE);
            let tx_queue_size = transport.queue_max_size(tx_queue_index).min(NET_QUEUE_SIZE);
            if rx_queue_size == 0 || tx_queue_size == 0 {
                // Multiqueue is optional in both directions. Refusing the
                // whole device here would leave a working single-pair NIC
                // unusable because its ceiling was optimistic.
                if pair_idx == 0 {
                    return Err(IoError::InvalidDeviceConfig(
                        "virtio-net function presents no receive or transmit queue",
                    ));
                }
                tracing::warn!(
                    advertised_pairs,
                    pair_budget = pair_budget.get(),
                    usable_pairs = pair_idx,
                    "virtio-net advertised more queue pairs than it presents; \
                     bringing up the pairs that exist"
                );
                break;
            }
            if !rx_queue_size.is_power_of_two() || !tx_queue_size.is_power_of_two() {
                // A ring length that is not a power of two has no valid
                // wrap, so this is the device model being wrong rather
                // than a capability the driver can do without.
                return Err(IoError::InvalidDeviceConfig(
                    "virtio-net queue size is not a power of two",
                ));
            }

            let mut rx_queue = VirtQueue::new(
                &transport,
                rx_queue_index,
                rx_queue_size,
                RX_CHAIN_LIMIT,
                features,
            )?;
            let tx_queue = VirtQueue::new(
                &transport,
                tx_queue_index,
                tx_queue_size,
                TX_CHAIN_LIMIT,
                features,
            )?;
            let rx_buffer_count = usize::from(rx_queue_size);
            let rx_returned = Arc::new(RxReturnedSlots {
                slots: SpinMutex::new(Vec::with_capacity(rx_buffer_count)),
            });
            let mut rx_slots: Vec<Arc<RxRingSlot<T>>> = Vec::with_capacity(rx_buffer_count);
            let rx_layout = Layout::from_size_align(rx_buffer_len, PAYLOAD_ALIGNMENT)
                .map_err(|_| IoError::DeviceFault)?;
            for slot_index in 0..rx_buffer_count {
                let slot = u16::try_from(slot_index).map_err(|_| IoError::DeviceFault)?;
                // The device writes a receive slot for the life of the
                // device and the driver recycles it, so it is resident
                // and the device never reads it.
                rx_slots.push(Arc::new(RxBufferSlot {
                    slot,
                    returned: rx_returned.clone(),
                    buffer: DeviceStorage(
                        transport
                            .bus()
                            .dma()
                            .allocate_resident(rx_layout, DmaAccess::WRITE)?,
                    ),
                }));
            }
            let mut rx_in_device = DescriptorBitSet::new(rx_buffer_count);
            let mut rx_slot_for_token = vec![0_u16; usize::from(rx_queue_size)].into_boxed_slice();
            let mut rx_post_position = vec![0_u64; usize::from(rx_queue_size)].into_boxed_slice();
            let mut rx_next_post_position = 0_u64;
            for (slot_index, slot) in rx_slots.iter().enumerate() {
                // SAFETY: bring-up owns every slot; none has been made
                // available to the device yet.
                let buffer = unsafe { &mut *slot.buffer_ptr() };
                let token = rx_queue.submit_output_deferred(&transport, buffer)?;
                rx_slot_for_token[usize::from(token)] = slot.slot;
                rx_post_position[usize::from(token)] = rx_next_post_position;
                rx_next_post_position += 1;
                assert!(
                    !rx_in_device.get(slot_index),
                    "virtio net RX slot was posted twice during initialization"
                );
                rx_in_device.set(slot_index);
            }
            rx_queue.publish();
            // A frame spans more than one slot only where merging is
            // negotiated, so that is exactly where the pool exists. It
            // holds as many frame buffers as the ring's byte capacity
            // can produce — never the narrower resource — up to a cap
            // that keeps the pool from dwarfing the ring when frames are
            // small.
            let rx_reassembly = if mergeable_rx_buffers {
                let ring_bytes = rx_buffer_len
                    .checked_mul(rx_buffer_count)
                    .ok_or(IoError::DeviceFault)?;
                let count = ring_bytes
                    .div_ceil(max_receive_frame_len)
                    .clamp(2, MAX_RX_REASSEMBLY_BUFFERS);
                Some(RxReassemblyPool::new(count, max_receive_frame_len)?)
            } else {
                None
            };
            let tx_buffer_count = usize::from(tx_queue_size);
            // One slab holds a fixed-width slot per descriptor. The driver
            // fills a slot and the device only reads it, for the life of
            // the device.
            let tx_slab_layout = Layout::from_size_align(
                tx_buffer_len
                    .checked_mul(tx_buffer_count)
                    .ok_or(IoError::DeviceFault)?,
                PAYLOAD_ALIGNMENT,
            )
            .map_err(|_| IoError::DeviceFault)?;
            let tx_buffers = transport
                .bus()
                .dma()
                .allocate_resident(tx_slab_layout, DmaAccess::READ)?;
            let tx_in_flight = DescriptorBitSet::new(tx_buffer_count);
            let tx_payloads = vec![None; tx_buffer_count].into_boxed_slice();

            let rx_view = rx_queue.used_ring_view();
            let rx_cursor = AtomicU32::new(rx_queue.used_cursor_bits());
            let tx_view = tx_queue.used_ring_view();
            let tx_cursor = AtomicU32::new(tx_queue.used_cursor_bits());

            queue_pairs.push(CachePadded::new(NetQueuePair {
                interrupt_count: AtomicU64::new(0),
                interrupt_owner: AtomicU16::new(pair_idx),
                rx_pool_stalls: AtomicU64::new(0),
                rx_length_errors: AtomicU64::new(0),
                interrupts: Notify::new(),
                background_interrupts: Notify::new(),
                direct_waiters: AtomicUsize::new(0),
                rx_view,
                rx_cursor,
                rx_state: SpinMutex::new(NetRxState {
                    rx_queue,
                    rx_in_device,
                    rx_slot_for_token,
                    rx_post_position,
                    rx_next_post_position,
                }),
                rx_returned,
                rx_slots: rx_slots.into_boxed_slice(),
                rx_reassembly,
                tx_view,
                tx_cursor,
                tx_state: SpinMutex::new(NetTxState {
                    tx_queue,
                    tx_buffers,
                    tx_buffer_len,
                    tx_in_flight,
                    tx_payloads,
                    ring_full: false,
                }),
            }));
        }

        // Optional control queue. Allocated AFTER all RX/TX queues
        // because virtio places it at index 2*max_pairs, not
        // immediately after the queues we activated.
        let max_pairs = device_max_pairs(&transport, features);
        let control = if features.device(NET_FEATURE_CTRL_VQ) {
            let ctrl_index = control_queue_index(max_pairs);
            let ctrl_size = transport.queue_max_size(ctrl_index).min(NET_QUEUE_SIZE);
            // The driver has already told the device it accepted
            // `CTRL_VQ`, so a control queue that cannot be brought up is
            // a device that disagrees with its own feature bits. Leaving
            // the slot empty here used to defer the failure to the first
            // command, where it surfaced as a bare "operation is not
            // supported" with nothing naming the queue (issue #91).
            if ctrl_size == 0 {
                return Err(IoError::InvalidDeviceConfig(
                    "virtio-net offered the control queue but presents no queue at its index",
                ));
            }
            if !ctrl_size.is_power_of_two() {
                return Err(IoError::InvalidDeviceConfig(
                    "virtio-net control queue size is not a power of two",
                ));
            }
            let queue = VirtQueue::new(
                &transport,
                ctrl_index,
                ctrl_size,
                CONTROL_CHAIN_LIMIT,
                features,
            )?;
            // The command is read by the device and the acknowledgement
            // written by it, both for the life of the device.
            let cmd_layout = Layout::from_size_align(CTRL_CMD_MAX_BYTES, PAYLOAD_ALIGNMENT)
                .map_err(|_| IoError::DeviceFault)?;
            let ack_layout =
                Layout::from_size_align(1, PAYLOAD_ALIGNMENT).map_err(|_| IoError::DeviceFault)?;
            let cmd_buffer = transport
                .bus()
                .dma()
                .allocate_resident(cmd_layout, DmaAccess::READ)?;
            let ack_buffer = transport
                .bus()
                .dma()
                .allocate_resident(ack_layout, DmaAccess::WRITE)?;
            Some(SpinMutex::new(NetControlState {
                queue,
                cmd_buffer,
                ack_buffer,
            }))
        } else {
            None
        };

        transport.set_status(
            DeviceStatus::ACKNOWLEDGE
                | DeviceStatus::DRIVER
                | DeviceStatus::FEATURES_OK
                | DeviceStatus::DRIVER_OK,
        );
        // Kick each RX queue so the device knows descriptors are
        // available for delivery on every pair.
        for (pair_idx, pair) in queue_pairs.iter().enumerate() {
            let _ = pair_idx;
            pair.rx_state
                .try_lock()
                .expect("freshly constructed RX queue cannot be contended")
                .rx_queue
                .notify(&transport);
        }

        let active_pairs = AtomicU16::new(
            u16::try_from(queue_pairs.len())
                .unwrap_or_else(|_| panic!("{} queue pairs exceed u16", queue_pairs.len())),
        );
        let device = Self {
            transport,
            queue_pairs: queue_pairs.into_boxed_slice(),
            active_pairs,
            control,
            rx_buffer_len,
            interrupts: Notify::new(),
            features,
            mac_address,
            max_frame_len,
            max_receive_frame_len,
            receive_limit_promised,
            header_len,
            tx_checksum_negotiated: features.device(NET_FEATURE_CSUM),
            tso_v4_negotiated: features.device(NET_FEATURE_HOST_TSO4),
            tso_v6_negotiated: features.device(NET_FEATURE_HOST_TSO6),
            tso_ecn_negotiated: features.device(NET_FEATURE_HOST_ECN),
            guest_checksum_negotiated: features.device(NET_FEATURE_GUEST_CSUM),
            mergeable_rx_buffers,
            guest_tso_v4_negotiated,
            guest_tso_v6_negotiated,
            guest_ufo_negotiated,
            status_negotiated: features.device(NET_FEATURE_STATUS),
            link_up: AtomicBool::new(true),
            rss,
            max_pairs,
            lost: Lost::new(),
        };
        device
            .link_up
            .store(read_link_up(&device.transport, features), Ordering::Relaxed);
        Ok(device)
    }

    /// Number of TX/RX queue pairs the device exposes. Always at
    /// least 1; greater than 1 only when both `VIRTIO_NET_F_MQ` and
    /// `VIRTIO_NET_F_CTRL_VQ` were negotiated and the device
    /// advertised multiple pairs.
    /// Descriptors in each TX queue: bounds the completion tokens a
    /// zero-copy caller must be able to pin payloads for.
    pub fn tx_queue_depth(&self) -> usize {
        usize::from(NET_QUEUE_SIZE)
    }

    /// Queue topology as the netstack capability struct.
    pub fn queue_topology(&self) -> QueueTopology {
        QueueTopology {
            rx_queues: self.queue_pair_count(),
            tx_queues: self.queue_pair_count(),
            tx_queue_depth: self.tx_queue_depth(),
            rss: self.steers_receives(),
        }
    }

    /// Whether the device steers received frames across its queues by
    /// flow hash, rather than delivering everything on queue zero.
    pub fn steers_receives(&self) -> bool {
        self.rss.is_some()
    }

    /// The capability set the network stack specializes its data paths
    /// from, as this device negotiated it.
    ///
    /// Every backend that owns a virtio-net device answers with this:
    /// what the device can do follows from the feature handshake, not
    /// from which machine the driver was instantiated on.
    pub fn interface_capabilities(&self) -> InterfaceCapabilities {
        InterfaceCapabilities {
            max_frame_len: self.max_frame_len,
            checksum: ChecksumOffload {
                // virtio-net reports on the transport checksum only. The
                // IPv4 header checksum is never covered by
                // VIRTIO_NET_F_GUEST_CSUM, so the stack keeps verifying
                // it in software.
                rx_ipv4: false,
                rx_tcp: self.guest_checksum_negotiated,
                rx_udp: self.guest_checksum_negotiated,
                tx_ipv4: false,
                tx_tcp: self.tx_checksum_negotiated,
                tx_udp: self.tx_checksum_negotiated,
            },
            segmentation: SegmentationOffload {
                tx_tcp_ipv4: self.tso_v4_negotiated,
                tx_tcp_ipv6: self.tso_v6_negotiated,
                rx_tcp_ipv4: self.guest_tso_v4_negotiated,
                rx_tcp_ipv6: self.guest_tso_v6_negotiated,
                max_tx_frame_bytes: self.max_transmit_frame_len(),
                max_rx_frame_bytes: self.max_receive_frame_len,
                tx_tcp_ecn: self.tso_ecn_negotiated,
            },
            queues: self.queue_topology(),
            events: EventDeliveryCapabilities {
                polling: true,
                interrupts: true,
                adaptive_moderation: false,
                rx_coalescing: self.notification_coalescing().enabled(),
                tx_coalescing: self.notification_coalescing().enabled(),
                rx_poll_budget: DEFAULT_POLL_BUDGET,
                tx_completion_budget: DEFAULT_POLL_BUDGET,
            },
            direct_tx_dma: true,
            direct_rx_dma: false,
        }
    }

    pub fn queue_pair_count(&self) -> usize {
        self.queue_pairs.len()
    }

    /// The feature set this device negotiated.
    pub fn features(&self) -> NegotiatedFeatures {
        self.features
    }

    /// Issues one control-queue command and waits for the device's ack.
    ///
    /// Every command the driver sends has the same shape — a one-byte
    /// class, a one-byte command id, a fixed payload, and a single ack
    /// byte back — so the submission lives here once and each caller
    /// only spells out its own payload.
    ///
    /// `expired` is asked between polls of the used ring. The queue lock
    /// is released for each poll, so the caller's check may look at the
    /// queue. A command that outlives
    /// its deadline is still the device's: its buffers live in the
    /// control state for the device's whole life, and the caller treats
    /// the device as lost.
    ///
    /// Commands are issued from bring-up and from `reinitialize`, each
    /// on one processor with nothing else running, and from
    /// [`Self::set_active_queue_pairs`], whose caller serialises it
    /// against itself and against a reset (the kernel issues it from a
    /// processor lifecycle step, which holds the transition lock a
    /// freeze also holds). So the control state's own lock is the only
    /// discipline needed: no second command can be between its
    /// submission and its ack.
    fn send_control_command(
        &self,
        class: u8,
        command: u8,
        payload: &[u8],
        expired: &mut impl FnMut() -> bool,
    ) -> Result<(), ControlError> {
        let Some(control) = self.control.as_ref() else {
            return Err(IoError::Unsupported.into());
        };
        {
            let mut state = control.lock();
            // Destructure under `&mut` so the split borrows of the
            // queue, cmd buffer, and ack buffer are independent for the
            // duration of the submission.
            let NetControlState {
                queue,
                cmd_buffer,
                ack_buffer,
            } = &mut *state;
            let cmd_buffer: &mut [u8] = cmd_buffer.as_mut();
            let ack_buffer: &mut [u8] = ack_buffer.as_mut();
            let len = 2 + payload.len();
            assert!(
                len <= cmd_buffer.len(),
                "virtio-net control command {class}/{command} needs {len} bytes but the scratch buffer holds {}",
                cmd_buffer.len()
            );
            cmd_buffer[0] = class;
            cmd_buffer[1] = command;
            cmd_buffer[2..len].copy_from_slice(payload);
            ack_buffer[0] = CTRL_ACK_PENDING;
            let cmd_slice: &[u8] = &cmd_buffer[..len];
            let ack_slice: &mut [u8] = &mut ack_buffer[..];
            let _token = queue.submit(&self.transport, &[cmd_slice], &mut [ack_slice])?;
            queue.notify(&self.transport);
        }
        // Spin-poll the used ring; the device handles the command
        // synchronously and `pop_used` becomes ready as soon as the
        // descriptor returns. The control queue is consulted only at
        // startup, on a reset and for infrequent runtime tweaks.
        loop {
            {
                let mut state = control.lock();
                if state.queue.pop_used()?.is_some() {
                    if state.ack_buffer.as_ref()[0] != CTRL_ACK_OK {
                        return Err(IoError::DeviceFault.into());
                    }
                    return Ok(());
                }
            }
            if expired() {
                return Err(ControlError::TimedOut);
            }
            core::hint::spin_loop();
        }
    }

    /// Tells the device which receive queues are live, steers receives
    /// across them, and programs notification coalescing: everything the
    /// control queue holds that is not in a ring.
    ///
    /// Nothing is stored for it. The RSS table and key come from the
    /// deterministic rules [`rss_indirection_entry`] and
    /// [`STANDARD_RSS_KEY`], and the coalescing budget is a constant, so
    /// a device that lost them is given them again by running this
    /// again.
    fn program_control(&self, expired: &mut impl FnMut() -> bool) -> Result<(), ControlError> {
        let active = self.active_queue_pair_count();
        self.send_live_pairs(active, expired)?;
        if self.features.device(NET_FEATURE_NOTF_COAL) {
            self.send_notification_coalescing(0..active, expired)?;
        }
        Ok(())
    }

    /// Tells the device that pairs `0..pairs` are live: inside the RSS
    /// configuration on a device that steers, through `VQ_PAIRS_SET` on
    /// one that does not. A single-pair device has nothing to be told.
    fn send_live_pairs(
        &self,
        pairs: usize,
        expired: &mut impl FnMut() -> bool,
    ) -> Result<(), ControlError> {
        if self.steers_receives() {
            self.send_rss_config(pairs, expired)
        } else if self.features.device(NET_FEATURE_MQ) && self.queue_pair_count() > 1 {
            self.send_set_vq_pairs(pairs, expired)
        } else {
            Ok(())
        }
    }

    /// How many queue pairs, from the first, the device delivers on and
    /// reads from now.
    pub fn active_queue_pair_count(&self) -> usize {
        usize::from(self.active_pairs.load(Ordering::Acquire))
    }

    /// Makes pairs `0..pairs` the live ones and reports the new count on
    /// the `virtio-net online` line.
    ///
    /// The command is polled without a deadline, as bring-up's are: the
    /// device answers it in the time a descriptor completes. A pair that
    /// becomes live again has its notification coalescing programmed
    /// again, because the per-virtqueue form addresses queues the device
    /// must hold live.
    ///
    /// # Concurrency contract
    ///
    /// The caller serialises this against itself and against a reset
    /// (see [`Self::send_control_command`]). It touches no ring: the
    /// pairs that stop being live keep their buffers posted and their
    /// in-flight transmissions, which complete or resume when the pair
    /// is live again, and every data path may keep running while it is
    /// issued.
    pub fn set_active_queue_pairs(&self, pairs: usize) -> IoResult<()> {
        self.program_active_pairs(pairs, &mut || false)
            .map_err(ControlError::without_deadline)
    }

    fn program_active_pairs(
        &self,
        pairs: usize,
        expired: &mut impl FnMut() -> bool,
    ) -> Result<(), ControlError> {
        assert!(
            (1..=self.queue_pair_count()).contains(&pairs),
            "virtio-net was asked to make {pairs} queue pairs live out of the {} it brought up",
            self.queue_pair_count()
        );
        let previous = self.active_queue_pair_count();
        self.send_live_pairs(pairs, expired)?;
        if pairs > previous && self.features.device(NET_FEATURE_NOTF_COAL) {
            self.send_notification_coalescing(previous..pairs, expired)?;
        }
        self.active_pairs.store(
            u16::try_from(pairs).unwrap_or_else(|_| panic!("{pairs} queue pairs exceed u16")),
            Ordering::Release,
        );
        self.log_online();
        Ok(())
    }

    /// The processor `pair`'s completions are delivered to.
    pub fn queue_pair_owner(&self, pair: usize) -> ProcessorId {
        ProcessorId::new(
            self.queue_pairs[self.normalize_pair_idx(pair)]
                .interrupt_owner
                .load(Ordering::Acquire),
        )
    }

    /// Records that `pair`'s completions are for `processor` from now
    /// on, which is the processor a single-line transport's interrupt
    /// handler wakes for the pair. A backend with per-pair messages
    /// retargets the pair's message as well.
    ///
    /// The caller serialises this, and names an online processor.
    pub fn steer_pair(&self, pair: usize, processor: ProcessorId) {
        assert!(
            pair < self.queue_pair_count(),
            "virtio-net pair {pair} was steered but only {} were brought up",
            self.queue_pair_count()
        );
        self.queue_pairs[pair]
            .interrupt_owner
            .store(processor.id(), Ordering::Release);
    }

    fn send_set_vq_pairs(
        &self,
        pairs: usize,
        expired: &mut impl FnMut() -> bool,
    ) -> Result<(), ControlError> {
        let pairs = u16::try_from(pairs).map_err(|_| IoError::DeviceFault)?;
        let mut payload = [0_u8; CTRL_MQ_PAIRS_PAYLOAD_BYTES];
        payload.copy_from_slice(&pairs.to_le_bytes());
        self.send_control_command(CTRL_CLASS_MQ, CTRL_CMD_MQ_VQ_PAIRS_SET, &payload, expired)
    }

    /// Programs notification coalescing for the live pairs in `pairs`.
    ///
    /// A per-CPU queue layout wants the per-virtqueue form: each pair is
    /// driven by its own processor at its own rate, and one device-wide
    /// setting would make an idle pair pay the busy pair's delay. When
    /// the device only offers the device-wide form the same budget is
    /// programmed once for receive and once for transmit, which is the
    /// same policy at a coarser grain, and `pairs` does not matter.
    fn send_notification_coalescing(
        &self,
        pairs: Range<usize>,
        expired: &mut impl FnMut() -> bool,
    ) -> Result<(), ControlError> {
        let budget = CoalescingBudget {
            max_packets: NET_NOTF_COAL_MAX_PACKETS,
            max_usecs: NET_NOTF_COAL_MAX_USECS,
        };
        if self.features.device(NET_FEATURE_VQ_NOTF_COAL) {
            for pair_idx in pairs {
                let pair_idx = u16::try_from(pair_idx).map_err(|_| IoError::DeviceFault)?;
                for queue in [rx_queue_index(pair_idx), tx_queue_index(pair_idx)] {
                    self.send_control_command(
                        CTRL_CLASS_NOTF_COAL,
                        CTRL_CMD_NOTF_COAL_VQ_SET,
                        &budget.encode_for_queue(queue),
                        expired,
                    )?;
                }
            }
            return Ok(());
        }
        self.send_control_command(
            CTRL_CLASS_NOTF_COAL,
            CTRL_CMD_NOTF_COAL_RX_SET,
            &budget.encode(),
            expired,
        )?;
        self.send_control_command(
            CTRL_CLASS_NOTF_COAL,
            CTRL_CMD_NOTF_COAL_TX_SET,
            &budget.encode(),
            expired,
        )
    }

    /// Hands the device the indirection table and the key the driver's
    /// own demux is defined in terms of.
    ///
    /// The table is not stored: entry `i` is [`rss_live_queue`] of it,
    /// which with every pair live is `i % pairs` — exactly what
    /// [`rss_indirection_entry`] computes when the receive path has to
    /// reach the same answer in software. Programming it this way is the
    /// whole point: a frame the device steers and a frame the driver
    /// hashes land on the same shard. With fewer pairs live, a slot
    /// whose pair is not live is folded onto a live one the same way
    /// the kernel folds that pair's shards, and every other slot keeps
    /// its queue.
    fn send_rss_config(
        &self,
        live: usize,
        expired: &mut impl FnMut() -> bool,
    ) -> Result<(), ControlError> {
        let brought_up = self.queue_pair_count();
        let pairs = u16::try_from(live).map_err(|_| IoError::DeviceFault)?;
        let mut payload = [0_u8; CTRL_RSS_CONFIG_PAYLOAD_BYTES];
        let mut offset = 0;
        let mut push = |bytes: &[u8]| {
            payload[offset..offset + bytes.len()].copy_from_slice(bytes);
            offset += bytes.len();
        };
        push(&NET_RSS_HASH_TYPES.to_le_bytes());
        // The mask is the table length minus one, which is why the
        // length has to be a power of two.
        push(&((RSS_INDIRECTION_ENTRIES - 1) as u16).to_le_bytes());
        // A frame the device cannot classify goes here — the same queue
        // the driver's own rule sends a frame with no flow to.
        push(&0_u16.to_le_bytes());
        for slot in 0..RSS_INDIRECTION_ENTRIES {
            let queue = rss_live_queue(slot, brought_up, live);
            push(&(queue as u16).to_le_bytes());
        }
        push(&pairs.to_le_bytes());
        push(&[RSS_KEY_BYTES as u8]);
        push(&STANDARD_RSS_KEY);
        assert_eq!(
            offset, CTRL_RSS_CONFIG_PAYLOAD_BYTES,
            "the RSS configuration payload was not filled exactly"
        );
        self.send_control_command(CTRL_CLASS_MQ, CTRL_CMD_MQ_RSS_CONFIG, &payload, expired)
    }

    /// Whether the device holds notifications back for a batch or a
    /// delay, and at what grain.
    pub fn notification_coalescing(&self) -> NotificationCoalescing {
        NotificationCoalescing {
            device_wide: self.features.device(NET_FEATURE_NOTF_COAL),
            per_queue: self.features.device(NET_FEATURE_VQ_NOTF_COAL),
        }
    }

    /// Handles an interrupt that names no queue, which is what every
    /// transport with a single interrupt line delivers.
    ///
    /// Returns the queue pairs that have — or may have — completions
    /// waiting, so the backend — which owns the `Cpu` and therefore the
    /// IPI — can wake those pairs' processors instead of every parked
    /// one. A pair whose ring lock another processor currently holds is
    /// included as possibly pending so a completion published during the
    /// hold never loses its wake.
    pub fn handle_interrupt(&self) -> QueuePairProgress {
        let status = self.transport.ack_interrupt();
        if status.config_change {
            self.refresh_link_state();
        }
        let mut progress = QueuePairProgress::none();
        for (pair_idx, pair) in self.queue_pairs.iter().enumerate() {
            if !pair.has_pending_completions() {
                continue;
            }
            progress.record(pair_idx);
            pair.raise_interrupt();
        }
        // A configuration change belongs to no pair, and neither does a
        // control-queue completion — and a completion that does belong
        // to a pair is still invisible to every waiter parked on a
        // different one, so the device-wide notification is raised on
        // every interrupt either way.
        self.interrupts.notify_all();
        progress
    }

    /// Handles an interrupt raised by one queue pair's own vector.
    ///
    /// A transport with per-queue interrupts already knows which pair
    /// made progress and has already delivered the message to that
    /// pair's processor, so there is nothing to scan and nobody else to
    /// wake: every pair has a packet pump parked on its own channel, so
    /// the completion has exactly the listener the park arms. A waiter
    /// parked on another pair learns of the frame from that pump, which
    /// hands it to its shard through the arrival signal — one hop, and
    /// no interrupt reaches for the interface-wide channel to do it.
    pub fn handle_interrupt_on(&self, pair_idx: usize) {
        let pair_idx = self.normalize_pair_idx(pair_idx);
        self.transport.ack_interrupt();
        self.queue_pairs[pair_idx].raise_interrupt();
    }

    /// Interrupts raised for one queue pair since boot.
    pub fn queue_interrupts(&self, pair_idx: usize) -> u64 {
        self.queue_pairs
            .get(self.normalize_pair_idx(pair_idx))
            .map_or(0, |pair| pair.interrupt_count.load(Ordering::Relaxed))
    }

    /// Times receive on this queue pair had to pause because every
    /// reassembly buffer was checked out. Nonzero means the reassembly
    /// pool is too small for the number of concurrent multi-buffer frames
    /// in flight.
    pub fn rx_pool_stalls(&self, pair_idx: usize) -> u64 {
        self.queue_pairs
            .get(self.normalize_pair_idx(pair_idx))
            .map_or(0, |pair| pair.rx_pool_stalls.load(Ordering::Relaxed))
    }

    /// Free reassembly buffers currently available on this queue pair.
    /// Zero while traffic is arriving indicates the driver cannot
    /// assemble chained frames until delivered frames are released.
    pub fn rx_pool_free(&self, pair_idx: usize) -> u32 {
        self.queue_pairs
            .get(self.normalize_pair_idx(pair_idx))
            .and_then(|pair| pair.rx_reassembly.as_ref())
            .map_or(0, |pool| pool.free_count() as u32)
    }

    /// Received frames dropped on this queue pair because they exceeded
    /// `max_receive_frame_len` when the device had not promised that
    /// limit (`VIRTIO_NET_F_MTU` not negotiated).
    pub fn rx_length_errors(&self, pair_idx: usize) -> u64 {
        self.queue_pairs
            .get(self.normalize_pair_idx(pair_idx))
            .map_or(0, |pair| pair.rx_length_errors.load(Ordering::Relaxed))
    }

    /// Handles an interrupt raised by the configuration-change vector.
    pub fn handle_configuration_interrupt(&self) {
        self.transport.ack_interrupt();
        self.refresh_link_state();
        self.interrupts.notify_all();
    }

    /// Waits for every frame the device holds for transmission to be
    /// sent and for the control queue to be idle, so the device may be
    /// reset. See [`crate::resume`] for the contract; `expired` says when
    /// the caller's deadline has passed.
    ///
    /// Each pair's completions are reaped here and the payloads they
    /// pinned released, exactly as the transmit path does. The receive
    /// queues are not waited on: their buffers are posted for frames
    /// that may never come.
    pub fn quiesce(&self, mut expired: impl FnMut() -> bool) -> Result<(), QuiesceError> {
        let device = DeviceType::Network;
        for (pair_idx, pair) in self.queue_pairs.iter().enumerate() {
            let queue = tx_queue_index(pair_idx as u16);
            settle(device, queue, &mut expired, || {
                let mut tx = pair
                    .tx_state
                    .try_lock()
                    .ok_or(QuiesceError::QueueBusy { device, queue })?;
                let reclaimed = Self::drain_tx_completions(&mut tx, usize::MAX);
                pair.sync_tx_cursor(&tx.tx_queue);
                reclaimed.map_err(|_| QuiesceError::DeviceFault { device, queue })?;
                Ok(tx.tx_queue.in_flight_chains())
            })?;
        }
        if let Some(control) = self.control.as_ref() {
            let queue = control_queue_index(self.max_pairs);
            settle(device, queue, &mut expired, || {
                let state = control
                    .try_lock()
                    .ok_or(QuiesceError::QueueBusy { device, queue })?;
                Ok(state.queue.in_flight_chains())
            })?;
        }
        Ok(())
    }

    /// The pair count the device advertises now, which the control
    /// queue's index is derived from.
    fn device_max_pairs(&self) -> u16 {
        device_max_pairs(&self.transport, self.features)
    }

    /// Brings a reset device back with the features it had, after
    /// [`Self::quiesce`].
    ///
    /// The device must still present the address, MTU and receive
    /// scaling limits it did. Every queue is programmed again at its
    /// memory. Each receive ring is posted again with exactly the slots
    /// the device owned: a slot the stack still holds on loan is not, and
    /// comes back through the usual returned-slot path when the stack
    /// drops it. Whatever the device had written into a posted slot is
    /// discarded. The live queue count, the receive steering and the
    /// notification coalescing are then programmed again over the
    /// control queue, the link state is read again, and the receive
    /// queues are kicked. The control commands are polled, because the
    /// machine is frozen: `expired` bounds each answer.
    ///
    /// A restore command that outlives `expired` loses the device for
    /// good: every later call answers [`ReinitError::DeviceLost`]. A
    /// failure leaves the device FAILED. The driver keeps no completion
    /// table, so there is no parked request to fail.
    pub fn reinitialize(&self, expired: impl FnMut() -> bool) -> Result<DeviceReset, ReinitError> {
        self.lost.refuse(DeviceType::Network)?;
        let outcome = self.lost.observe(self.restore(expired));
        conclude(&self.transport, outcome, |_| {})
    }

    fn restore(&self, mut expired: impl FnMut() -> bool) -> Result<DeviceReset, ReinitError> {
        let device = DeviceType::Network;
        renegotiate(&self.transport, self.features)?;

        let changed = |what| ReinitError::DeviceChanged { device, what };
        if read_mac_address(&self.transport) != self.mac_address {
            return Err(changed("the hardware address"));
        }
        let wire = read_wire_config(&self.transport, self.features);
        let large_receive = self.guest_tso_v4_negotiated
            || self.guest_tso_v6_negotiated
            || self.guest_ufo_negotiated;
        if wire.map(|wire| (wire.max_frame_len, large_receive || wire.mtu_negotiated))
            != Some((self.max_frame_len, self.receive_limit_promised))
        {
            return Err(changed("the MTU"));
        }
        if wire.and_then(|wire| wire.rss) != self.rss {
            return Err(changed("the receive scaling limits"));
        }
        if self.device_max_pairs() != self.max_pairs {
            return Err(changed("the number of queue pairs it advertises"));
        }

        for (pair_idx, pair) in self.queue_pairs.iter().enumerate() {
            let tx_queue = tx_queue_index(pair_idx as u16);
            let rx_queue = rx_queue_index(pair_idx as u16);
            let mut tx = pair.tx_state.try_lock().ok_or(ReinitError::QueueBusy {
                device,
                queue: tx_queue,
            })?;
            tx.tx_queue.reinitialize(&self.transport)?;
            pair.sync_tx_cursor(&tx.tx_queue);
            drop(tx);
            let mut rx = pair.rx_state.try_lock().ok_or(ReinitError::QueueBusy {
                device,
                queue: rx_queue,
            })?;
            let state = &mut *rx;
            state.rx_queue.reinitialize_discarding(&self.transport)?;
            pair.sync_rx_cursor(&state.rx_queue);
            // The slots the device owned are the ones posted again; the
            // bits are cleared first because posting asserts the slot is
            // not already the device's.
            let owned: Vec<u16> = (0..pair.rx_slots.len())
                .filter(|slot| state.rx_in_device.get(*slot))
                .map(|slot| slot as u16)
                .collect();
            for slot in &owned {
                state.rx_in_device.clear(usize::from(*slot));
            }
            state.rx_next_post_position = 0;
            for slot in owned {
                self.repost_rx_buffer_deferred(pair_idx, state, slot)
                    .map_err(|error| ReinitError::Restore {
                        device,
                        what: "the receive buffers",
                        error,
                    })?;
            }
            state.rx_queue.publish();
        }
        if let Some(control) = self.control.as_ref() {
            control
                .try_lock()
                .ok_or(ReinitError::QueueBusy {
                    device,
                    queue: control_queue_index(self.max_pairs),
                })?
                .queue
                .reinitialize(&self.transport)?;
        }
        driver_ok(&self.transport);
        for pair in self.queue_pairs.iter() {
            pair.rx_state
                .try_lock()
                .expect("the receive lock was just released")
                .rx_queue
                .notify(&self.transport);
        }

        self.program_control(&mut expired)
            .map_err(|error| match error {
                ControlError::TimedOut => ReinitError::RestoreTimedOut {
                    device,
                    what: "the queue pairs, receive steering or notification coalescing",
                },
                ControlError::Device(error) => ReinitError::Restore {
                    device,
                    what: "the queue pairs, receive steering or notification coalescing",
                    error,
                },
            })?;
        self.refresh_link_state();
        self.interrupts.notify_all();
        Ok(DeviceReset { device })
    }

    /// Carrier as of the last configuration-change interrupt.
    pub fn link_state(&self) -> LinkState {
        if self.link_up.load(Ordering::Acquire) {
            LinkState::Up
        } else {
            LinkState::Down
        }
    }

    /// Re-reads the link status out of the configuration space and
    /// publishes it. Logged only on a transition: a configuration change
    /// can be raised for anything the device keeps there.
    fn refresh_link_state(&self) -> LinkState {
        let up = read_link_up(&self.transport, self.features);
        if self.link_up.swap(up, Ordering::AcqRel) != up {
            tracing::info!(link_up = up, "virtio-net link state changed");
        }
        if up { LinkState::Up } else { LinkState::Down }
    }

    /// Whether VIRTIO_NET_F_CSUM was negotiated, allowing frames with
    /// partial checksums the device finishes on transmit.
    pub fn tx_checksum_negotiated(&self) -> bool {
        self.tx_checksum_negotiated
    }

    /// Whether the device performs TCP segmentation for the given
    /// address family, allowing oversized TX segments.
    pub fn tso_negotiated(&self, ipv6: bool) -> bool {
        if ipv6 {
            self.tso_v6_negotiated
        } else {
            self.tso_v4_negotiated
        }
    }

    /// Whether the device accepts `VIRTIO_NET_HDR_GSO_ECN` on an
    /// oversized frame (VIRTIO_NET_F_HOST_ECN).
    pub fn tso_ecn_negotiated(&self) -> bool {
        self.tso_ecn_negotiated
    }

    /// A segmented frame may only be submitted for a family the device
    /// agreed to split, and may only be marked ECN-capable when the
    /// device agreed to that too.
    fn assert_segmentation_negotiated(&self, gso: TxGsoMeta) {
        assert!(
            self.tso_negotiated(gso.ipv6),
            "segmented frame submitted without negotiated VIRTIO_NET_F_HOST_TSO"
        );
        assert!(
            !gso.ecn || self.tso_ecn_negotiated,
            "ECN-capable segmented frame submitted without negotiated VIRTIO_NET_F_HOST_ECN"
        );
    }

    /// Largest frame the driver hands the device in one submission.
    ///
    /// Equal to [`Self::max_frame_len`] until a TCP segmentation family
    /// is negotiated, at which point the driver may submit one
    /// oversized frame for the device to split. The ceiling is the
    /// widest packet an IP length field can describe plus its Ethernet
    /// header, matching the receive-side bound in virtio 1.2
    /// §5.1.6.3.1.
    pub fn max_transmit_frame_len(&self) -> usize {
        if self.tso_v4_negotiated || self.tso_v6_negotiated {
            MAX_SEGMENTED_TRANSMIT_FRAME_BYTES
        } else {
            self.max_frame_len
        }
    }

    pub fn mac_address(&self) -> [u8; 6] {
        self.mac_address
    }

    pub fn max_frame_len(&self) -> usize {
        self.max_frame_len
    }

    /// Largest frame the device may deliver, which exceeds
    /// [`Self::max_frame_len`] once receive segmentation offload is
    /// negotiated.
    pub fn max_receive_frame_len(&self) -> usize {
        self.max_receive_frame_len
    }

    /// Whether the device reports per received frame what it did about
    /// the transport checksum (VIRTIO_NET_F_GUEST_CSUM).
    pub fn guest_checksum_negotiated(&self) -> bool {
        self.guest_checksum_negotiated
    }

    /// Whether the device may coalesce received segments of the given
    /// address family into one frame (VIRTIO_NET_F_GUEST_TSO4/6).
    pub fn large_receive_negotiated(&self, ipv6: bool) -> bool {
        if ipv6 {
            self.guest_tso_v6_negotiated
        } else {
            self.guest_tso_v4_negotiated
        }
    }

    /// Whether the device may spread one received frame across several
    /// receive buffers (VIRTIO_NET_F_MRG_RXBUF).
    pub fn mergeable_rx_buffers(&self) -> bool {
        self.mergeable_rx_buffers
    }

    /// Drains up to `budget` frames from one RX queue pair without
    /// waiting for its lock, lending each to `sink` while the pair is
    /// held, and reports `None` when another processor holds it.
    ///
    /// Delivery happens under the pair's receive state, not after it is
    /// released. A drain that popped a batch and let go before handing
    /// it on would race every other drainer of the same pair: a second
    /// processor could pop the frames behind the batch and deliver them
    /// first, and the stack would read each overtaken segment as a hole
    /// and owe a duplicate acknowledgement for it. Holding the pair
    /// across `sink` makes ring order the delivery order. Lock order is
    /// therefore this pair's receive state, then whatever `sink` takes;
    /// nothing takes the receive state while holding one of those,
    /// because nothing waits for the receive state at all — every
    /// entry is a `try_lock`.
    ///
    /// The buffer under each frame is on loan for this pass alone: the
    /// frame is dropped as soon as `sink` returns, and the slots the
    /// pass freed are posted back to the device, and the device kicked,
    /// before the pair is released.
    ///
    /// Releasing the pair with completions still on the ring — the
    /// budget ran out, or the device completed more while `sink` ran —
    /// wakes the pair's waiters, because whoever tried the pair in the
    /// meantime was turned away and parked, and with
    /// `VIRTIO_RING_F_EVENT_IDX` the device may not raise another
    /// interrupt for completions already past the used event.
    ///
    /// One pair per call: the caller owns the sweep across pairs,
    /// because only it knows which pair its processor should look at
    /// first. The index is normalized like the TX pair entry points, so
    /// a caller indexing by processor still lands on a real pair when
    /// the device has fewer pairs than the machine has processors.
    ///
    /// A chain this driver refuses ends the drain. The frames in front
    /// of it have already been through `sink`, so the [`RxDrain`]
    /// counts them beside the error.
    pub fn try_receive_frames_immediate_on_pair<Sink>(
        &self,
        pair_idx: usize,
        budget: usize,
        mut sink: Sink,
    ) -> Option<RxDrain>
    where
        Sink: FnMut(&RxFrame),
    {
        let pair_idx = self.normalize_pair_idx(pair_idx);
        let pair = &self.queue_pairs[pair_idx];
        let drain = {
            let mut state = pair.rx_state.try_lock()?;
            self.drain_rx_ring(pair_idx, &mut state, budget, &mut sink)
        };
        pair.wake_for_rx_backlog();
        Some(drain)
    }

    /// One held pass over a receive ring: returned slots back to the
    /// device, up to `budget` frames off the ring (handing valid ones to
    /// `sink` and counting dropped ones against the budget too), and the
    /// slots those frames freed back to the device again.
    fn drain_rx_ring<Sink>(
        &self,
        pair_idx: usize,
        state: &mut NetRxState<T>,
        budget: usize,
        sink: &mut Sink,
    ) -> RxDrain
    where
        Sink: FnMut(&RxFrame),
    {
        let mut reposted = match self.repost_returned_rx_buffers(pair_idx, state) {
            Ok(count) => count,
            Err(error) => return RxDrain::refused(0, error),
        };
        let mut received = 0usize;
        let mut consumed = 0usize;
        let mut refusal = None;
        while consumed < budget {
            match self.receive_next_frame(pair_idx, state, &mut reposted) {
                Ok(RxStep::Frame(frame)) => {
                    sink(&frame);
                    // The loan ends here: dropping the frame puts its
                    // slot on the pair's returned list, which the
                    // repost below hands back to the device.
                    drop(frame);
                    received += 1;
                    consumed += 1;
                }
                Ok(RxStep::Dropped) => {
                    consumed += 1;
                }
                Ok(RxStep::Empty) => break,
                Err(error) => {
                    refusal = Some(error);
                    break;
                }
            }
        }
        match self.repost_returned_rx_buffers(pair_idx, state) {
            Ok(count) => reposted += count,
            Err(error) => {
                refusal.get_or_insert(error);
            }
        }
        if reposted != 0 {
            state.rx_queue.publish();
            // Kick the device once for the whole drain batch: after the RX ring
            // runs dry QEMU/vhost-net re-enables notification and parks arrived
            // packets until the guest signals fresh buffers, so batching the
            // kick to once per drain preserves liveness while avoiding an MMIO
            // VM-exit per frame.
            state.rx_queue.notify(&self.transport);
        }
        self.queue_pairs[pair_idx].sync_rx_cursor(&state.rx_queue);
        RxDrain { received, refusal }
    }

    /// Takes the next completed frame off a receive ring, assembling a
    /// mergeable chain when the device split one across buffers.
    ///
    /// [`RxStep::Empty`] means the ring has nothing ready — or, when a
    /// chain would need a reassembly buffer and none is free, that the
    /// caller should come back after releasing the frames it already
    /// holds. The used entries stay in the ring either way, so nothing
    /// is dropped.
    fn receive_next_frame(
        &self,
        pair_idx: usize,
        state: &mut NetRxState<T>,
        reposted: &mut usize,
    ) -> IoResult<RxStep> {
        let reassembly = self.queue_pairs[pair_idx].rx_reassembly.as_ref();
        if reassembly.is_some_and(|pool| !pool.has_free()) {
            self.queue_pairs[pair_idx]
                .rx_pool_stalls
                .fetch_add(1, Ordering::Relaxed);
            return Ok(RxStep::Empty);
        }
        let Some((token, used_len)) = state.rx_queue.pop_used_with_len()? else {
            return Ok(RxStep::Empty);
        };
        let (slot_index, position) = Self::complete_rx_slot(state, token);
        let used_len = used_len as usize;
        if used_len < self.header_len || used_len > self.rx_buffer_len {
            self.repost_rx_buffer_deferred(pair_idx, state, slot_index)?;
            *reposted += 1;
            return Err(IoError::DeviceFault);
        }
        let slot = &self.queue_pairs[pair_idx].rx_slots[usize::from(slot_index)];
        let header = RxHeader::parse(&slot.buffer()[..self.header_len], self.header_len);
        // How many used entries this frame owns is settled before
        // anything else the header says, because it is what lets a
        // refusal below give the whole chain back rather than the head
        // alone. A `num_buffers` of zero names no chain at all, so that
        // one reposts the head by itself, like a head whose length made
        // the header unreadable.
        let buffers = if self.mergeable_rx_buffers {
            usize::from(header.num_buffers)
        } else {
            1
        };
        if buffers == 0 {
            self.repost_rx_buffer_deferred(pair_idx, state, slot_index)?;
            *reposted += 1;
            return Err(IoError::DeviceFault);
        }
        let offload = match self.rx_offload(header) {
            Ok(offload) => offload,
            Err(error) => {
                self.refuse_rx_chain(pair_idx, state, slot_index, buffers - 1, reposted)?;
                return Err(error);
            }
        };
        // Enforce `max_receive_frame_len` with one rule on both
        // single-buffer frames and mergeable chains.
        if !self.frame_bytes_fit(0, used_len - self.header_len) {
            return self.reject_oversized_frame(pair_idx, state, slot_index, buffers - 1, reposted);
        }
        if buffers == 1 {
            // The frame stays in the receive slot it landed in: the
            // handle keeps that slot out of the free list until the
            // last reader drops the frame.
            return Ok(RxStep::Frame(RxFrame::with_offload(
                Bytes::from_owner(RxFrameOwner {
                    slot: slot.clone(),
                    range: self.header_len..used_len,
                }),
                offload,
            )));
        }
        let pool = reassembly.ok_or(IoError::DeviceFault)?;
        // The checkout is the frame's owner from here on, so every exit
        // out of the assembly returns the reassembly buffer: dropping
        // `owner` on either a fault or an oversized drop returns it the
        // same way a delivered frame does when the stack drops it.
        let mut owner = pool.take().ok_or(IoError::DeviceFault)?;
        let head = RxChainHead {
            slot: slot_index,
            position,
            used_len,
        };
        // Every receive slot of the chain goes back to the device
        // whether the assembly succeeded, dropped an oversized frame, or
        // faulted; the head slot is released by the assembly itself.
        let Some(assembled) =
            self.assemble_rx_chain(pair_idx, state, head, buffers, &owner.slot, reposted)?
        else {
            return Ok(RxStep::Dropped);
        };
        owner.range = 0..assembled;
        Ok(RxStep::Frame(RxFrame::with_offload(
            Bytes::from_owner(owner),
            offload,
        )))
    }

    /// Copies a mergeable receive chain into `target` and returns the
    /// assembled frame length, or `Ok(None)` when the chain exceeded an
    /// unnegotiated frame limit and was dropped as a length error.
    ///
    /// The device fills a chain out of consecutively available buffers
    /// and publishes the whole group before the driver can see any of
    /// it, so the tail buffers are already in the used ring and carry
    /// the available-ring positions that follow the head's. A device
    /// that breaks either half of that has handed over a frame this
    /// driver cannot reconstruct, and the chain is refused rather than
    /// stitched together out of unrelated buffers.
    fn assemble_rx_chain(
        &self,
        pair_idx: usize,
        state: &mut NetRxState<T>,
        head: RxChainHead,
        buffers: usize,
        target: &Arc<RxBufferSlot<HeapStorage>>,
        reposted: &mut usize,
    ) -> IoResult<Option<usize>> {
        let head_slot = &self.queue_pairs[pair_idx].rx_slots[usize::from(head.slot)];
        let mut assembled = head.used_len - self.header_len;
        // SAFETY: `target` was taken out of the reassembly pool's free
        // list by this drain and is not referenced by any live frame,
        // and the caller holds the receive state that serialises drains.
        let assembly = unsafe { &mut *target.buffer_ptr() };
        assembly[..assembled].copy_from_slice(&head_slot.buffer()[self.header_len..head.used_len]);
        self.repost_rx_buffer_deferred(pair_idx, state, head.slot)?;
        *reposted += 1;
        let mut expected_position = head.position;
        for index in 1..buffers {
            expected_position += 1;
            let Some((token, used_len)) = state.rx_queue.pop_used_with_len()? else {
                return Err(IoError::DeviceFault);
            };
            let (slot_index, position) = Self::complete_rx_slot(state, token);
            let used_len = used_len as usize;
            let remaining_tails = buffers - 1 - index;
            if position != expected_position || used_len > self.rx_buffer_len {
                // The chain is refused whole: this buffer goes back
                // together with the `remaining_tails` tails still
                // sitting behind it in the used ring.
                self.refuse_rx_chain(pair_idx, state, slot_index, remaining_tails, reposted)?;
                return Err(IoError::DeviceFault);
            }
            if !self.frame_bytes_fit(assembled, used_len) {
                self.reject_oversized_frame(
                    pair_idx,
                    state,
                    slot_index,
                    remaining_tails,
                    reposted,
                )?;
                return Ok(None);
            }
            let slot = &self.queue_pairs[pair_idx].rx_slots[usize::from(slot_index)];
            // Only the head buffer of a mergeable chain carries the
            // virtio-net header; the rest are frame bytes end to end.
            assembly[assembled..assembled + used_len].copy_from_slice(&slot.buffer()[..used_len]);
            assembled += used_len;
            self.repost_rx_buffer_deferred(pair_idx, state, slot_index)?;
            *reposted += 1;
        }
        // Expose the reposted slots in RAM right away so a polling host device
        // can refill immediately, while deferring the MMIO `notify` to once at
        // the end of `drain_rx_ring`.
        state.rx_queue.publish();
        Ok(Some(assembled))
    }

    /// Whether `added` more payload bytes keep a frame of `assembled`
    /// bytes within `max_receive_frame_len`.
    fn frame_bytes_fit(&self, assembled: usize, added: usize) -> bool {
        assembled
            .checked_add(added)
            .is_some_and(|end| end <= self.max_receive_frame_len)
    }

    /// Returns an oversized frame's buffers to the device and decides
    /// whether the violation is a device fault or a length error.
    ///
    /// When the device promised `max_receive_frame_len` (through
    /// `VIRTIO_NET_F_MTU` or receive segmentation offload), or when the
    /// chain was truncated short of `num_buffers`, the violation faults
    /// the device. Otherwise the limit is only this driver's
    /// `DEFAULT_IP_MTU` assumption, so the frame is dropped and counted
    /// in `rx_length_errors`.
    fn reject_oversized_frame(
        &self,
        pair_idx: usize,
        state: &mut NetRxState<T>,
        slot_index: u16,
        remaining_tails: usize,
        reposted: &mut usize,
    ) -> IoResult<RxStep> {
        let complete =
            self.refuse_rx_chain(pair_idx, state, slot_index, remaining_tails, reposted)?;
        if self.receive_limit_promised || !complete {
            return Err(IoError::DeviceFault);
        }
        self.queue_pairs[pair_idx]
            .rx_length_errors
            .fetch_add(1, Ordering::Relaxed);
        Ok(RxStep::Dropped)
    }

    /// Gives a refused mergeable chain back to the device whole: the
    /// buffer the refusal stopped on, and the `tails` used entries the
    /// device published behind it.
    ///
    /// A chain is consumed whole or refused whole. Only the head buffer
    /// of a chain carries a virtio-net header, and `num_buffers` in it
    /// is the only thing that says how many used entries the frame
    /// owns. A refusal that reposts its own buffer alone therefore
    /// leaves the rest of the chain in the used ring, and the next
    /// drain pops one of those tails and treats it as a head:
    /// `RxHeader::parse` reads frame payload as a header, so
    /// `num_buffers`, `flags` and `gso_type` all come out of arbitrary
    /// bytes and the drain either faults again or stitches a chain
    /// together out of unrelated frames. One refused chain of N buffers
    /// becomes N-1 further refusals. Draining the tails here is what
    /// leaves the next drain looking at a real head.
    ///
    /// The tails go back unread: the frame is already lost, and the
    /// only thing left to get right is the ring. Returns `true` when
    /// every claimed tail was present in the used ring, or `false` when
    /// a tail the device had not published yet ended the walk — the
    /// device still owns that buffer, so there is nothing to hand back
    /// and nothing this drain can do about it.
    fn refuse_rx_chain(
        &self,
        pair_idx: usize,
        state: &mut NetRxState<T>,
        refused_slot: u16,
        tails: usize,
        reposted: &mut usize,
    ) -> IoResult<bool> {
        self.repost_rx_buffer_deferred(pair_idx, state, refused_slot)?;
        *reposted += 1;
        let mut complete = true;
        for _ in 0..tails {
            let Some((token, _)) = state.rx_queue.pop_used_with_len()? else {
                complete = false;
                break;
            };
            let (slot_index, _) = Self::complete_rx_slot(state, token);
            self.repost_rx_buffer_deferred(pair_idx, state, slot_index)?;
            *reposted += 1;
        }
        Ok(complete)
    }

    /// Translates the device's per-frame receive header into the
    /// metadata the network stack decides checksum trust from.
    fn rx_offload(&self, header: RxHeader) -> IoResult<RxFrameOffload> {
        let needs_csum = header.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0;
        let data_valid = header.flags & VIRTIO_NET_HDR_F_DATA_VALID != 0;
        // virtio 1.2 §5.1.6.1: a frame is either partially checksummed
        // or validated, never both, and neither may appear without
        // VIRTIO_NET_F_GUEST_CSUM.
        if needs_csum && data_valid {
            return Err(IoError::DeviceFault);
        }
        if (needs_csum || data_valid) && !self.guest_checksum_negotiated {
            return Err(IoError::DeviceFault);
        }
        let checksum = if data_valid {
            RxChecksumReport::Validated
        } else if needs_csum {
            RxChecksumReport::Partial {
                start: header.csum_start,
                offset: header.csum_offset,
            }
        } else {
            RxChecksumReport::Unverified
        };
        let large_receive_segment_bytes = match header.gso_family() {
            VIRTIO_NET_HDR_GSO_NONE => None,
            VIRTIO_NET_HDR_GSO_TCPV4 if self.guest_tso_v4_negotiated => Some(header.gso_size),
            VIRTIO_NET_HDR_GSO_TCPV6 if self.guest_tso_v6_negotiated => Some(header.gso_size),
            VIRTIO_NET_HDR_GSO_UDP if self.guest_ufo_negotiated => Some(header.gso_size),
            // A segmentation type the driver never asked for: the device
            // is delivering a frame this driver cannot account for.
            _ => return Err(IoError::DeviceFault),
        };
        Ok(RxFrameOffload {
            checksum,
            large_receive_segment_bytes,
            flow_hash: header.flow_hash(),
        })
    }

    /// Maps a caller-provided queue pair index onto the live
    /// queue-pair ring. This lets CPU/shard indices exceed the
    /// device's negotiated queue-pair count without adding a legacy
    /// single-queue code path.
    fn normalize_pair_idx(&self, pair_idx: usize) -> usize {
        if self.queue_pairs.is_empty() {
            return 0;
        }
        pair_idx % self.queue_pairs.len()
    }

    pub fn reclaim_transmit_completions_immediate_on_pair(
        &self,
        pair_idx: usize,
        budget: usize,
    ) -> IoResult<Option<usize>> {
        let pair_idx = self.normalize_pair_idx(pair_idx);
        let pair = &self.queue_pairs[pair_idx];
        let Some(mut state) = pair.tx_state.try_lock() else {
            return Ok(None);
        };
        let reclaimed = Self::drain_tx_completions(&mut state, budget);
        pair.sync_tx_cursor(&state.tx_queue);
        Ok(Some(reclaimed?))
    }

    /// Allocates a zeroed transmit payload buffer of `bytes` bytes the
    /// device can reach.
    ///
    /// A scatter frame's payload is read in place, so it has to be memory
    /// the device owns before it is queued: the caller fills the buffer it
    /// was going to copy into anyway and freezes it with
    /// `Bytes::from_owner`.
    ///
    /// The payload lives for one write and is read, never written, by the
    /// device. A refusal, [`IoError::Replenishing`] or
    /// [`IoError::Exhausted`], is waited out through
    /// [`VirtioNetDevice::want_transmit_space`].
    pub fn transmit_payload(&self, bytes: usize) -> IoResult<TransportBuffer<T>> {
        let layout =
            Layout::from_size_align(bytes, PAYLOAD_ALIGNMENT).map_err(|_| IoError::OutOfBounds)?;
        Ok(self
            .transport
            .bus()
            .dma()
            .allocate(layout, DmaAccess::READ)?)
    }

    /// The bus memory's [`DmaMemory::want_space`], for a caller whose
    /// [`VirtioNetDevice::transmit_payload`] was refused.
    pub fn want_transmit_space(&self) -> DmaSpaceMark {
        self.transport.bus().dma().want_space()
    }

    /// The bus memory's [`DmaMemory::space_mark`].
    pub fn transmit_space_mark(&self) -> DmaSpaceMark {
        self.transport.bus().dma().space_mark()
    }

    /// The bus memory's [`DmaMemory::space_changed`].
    pub fn transmit_space_changed(
        &self,
        mark: DmaSpaceMark,
    ) -> impl Future<Output = ()> + Send + '_ {
        self.transport.bus().dma().space_changed(mark)
    }

    /// The bus memory's [`DmaMemory::short_of_space`].
    pub fn transmit_short_of_space(&self) -> bool {
        self.transport.bus().dma().short_of_space()
    }

    /// Immediate zero-copy TX: headers are copied into the descriptor
    /// slot behind the virtio-net header while the payload is chained
    /// as an external read-only descriptor. The driver holds each
    /// accepted payload's refcounted handle until the used ring returns
    /// its descriptor, so the caller may drop its own handle as soon as
    /// the submission is accepted.
    pub fn try_transmit_scatter_immediate_on_pair(
        &self,
        pair_idx: usize,
        frames: &[helios_netstack::TxFrameRef<'_>],
    ) -> IoResult<Option<usize>> {
        let pair_idx = self.normalize_pair_idx(pair_idx);
        let pair = &self.queue_pairs[pair_idx];
        let Some(mut state) = pair.tx_state.try_lock() else {
            return Ok(None);
        };
        let mut reclaimed_once = false;
        let mut submitted = 0usize;
        // Placing a frame can fail after earlier frames of the batch are
        // already on the ring. Those frames must reach the device whatever
        // happens, so a failure leaves this block through `placed` and lands
        // on the publish below instead of returning past it.
        let placed: IoResult<()> = 'place: {
            for frame in frames {
                let checksum = frame.checksum.map(TxChecksumMeta::from);
                let gso = frame.segmentation.map(TxGsoMeta::from);
                if checksum.is_some() {
                    assert!(
                        self.tx_checksum_negotiated,
                        "checksum-offload frame submitted without negotiated VIRTIO_NET_F_CSUM"
                    );
                }
                if let Some(gso) = gso {
                    self.assert_segmentation_negotiated(gso);
                }
                let payload = frame.payload.filter(|payload| !payload.is_empty());
                // A frame is one buffer (the slot-resident prefix) plus one
                // more when it carries a scatter payload. Asking the ring
                // rather than counting descriptors is what lets an indirect
                // chain cost a single ring slot instead of two.
                let buffers = if payload.is_some() { 2 } else { 1 };
                if !state.tx_queue.has_room_for(buffers) {
                    if !reclaimed_once {
                        reclaimed_once = true;
                        let reclaim = Self::drain_tx_completions(&mut state, frames.len().max(1));
                        pair.sync_tx_cursor(&state.tx_queue);
                        if let Err(error) = reclaim {
                            break 'place Err(error);
                        }
                    }
                    if !state.tx_queue.has_room_for(buffers) {
                        state.ring_full = true;
                        break;
                    }
                }
                let NetTxState {
                    tx_queue,
                    tx_buffers,
                    tx_buffer_len,
                    tx_in_flight,
                    tx_payloads,
                    ..
                } = &mut *state;
                let token = tx_queue.next_free_descriptor();
                let token_index = usize::from(token);
                assert!(
                    !tx_in_flight.get(token_index),
                    "virtio net TX descriptor {token} is still in flight"
                );
                let slot = tx_slot_buffer(tx_buffers.as_mut(), *tx_buffer_len, token_index);
                let prefix_len =
                    match write_tx_payload(slot, self.header_len, frame.bytes, checksum, gso) {
                        Ok(len) => len,
                        Err(error) => break 'place Err(error),
                    };
                let prefix: &[u8] = &slot[..prefix_len];
                let submission = match payload {
                    Some(payload) => tx_queue
                        .submit_read_only_chain_deferred(&self.transport, &[prefix, payload]),
                    None => tx_queue.submit_read_only_deferred(&self.transport, prefix),
                };
                let submitted_token = match submission {
                    Ok(token) => token,
                    Err(error) => break 'place Err(error),
                };
                assert_eq!(
                    submitted_token, token,
                    "virtio net TX descriptor allocation moved while scatter frame was prepared"
                );
                tx_in_flight.set(token_index);
                // The device now owns the descriptor and reads the payload
                // in place; the handle stays here until it hands the
                // descriptor back.
                tx_payloads[token_index] = payload.cloned();
                submitted += 1;
            }
            Ok(())
        };
        if submitted != 0 {
            state.tx_queue.publish();
            state.tx_queue.notify(&self.transport);
        }
        match placed {
            Ok(()) => Ok(Some(submitted)),
            // The published frames are accepted and reported as such; the
            // frame that failed is left to the caller's next pass, where it
            // heads its batch and returns its error with nothing in flight.
            Err(error) if submitted != 0 => {
                tracing::warn!(
                    %error,
                    submitted,
                    "virtio-net transmit batch stopped at a frame that could not be placed"
                );
                Ok(Some(submitted))
            }
            Err(error) => Err(error),
        }
    }

    /// Samples the counters a queue pair's waiter races against: the
    /// pair's own interrupts and the device-wide ones that belong to no
    /// pair.
    ///
    /// Taken before the caller inspects whatever it means to wait for.
    /// The sample is what makes the wait safe to build afterwards, and
    /// the reason it is a separate call is that the decision of *what*
    /// to wait for happens above this driver.
    pub fn interrupt_mark(&self, pair_idx: usize) -> InterfaceEventMark {
        let pair_idx = self.normalize_pair_idx(pair_idx);
        InterfaceEventMark {
            queue: self.queue_pairs[pair_idx].interrupts.generation(),
            device: Some(self.interrupts.generation()),
        }
    }

    /// Waits for progress on one queue pair past `mark`, and while
    /// `mark.device` is armed also for anything the device reports on
    /// the interface-wide channel.
    ///
    /// An operation belongs to one shard, which drains one pair, so this
    /// is what its wait parks on: a completion on another pair is not
    /// progress it can use, and waking for it would cost the same as
    /// waking the task that did make progress. Who keeps `mark.device`
    /// armed is the waiter's business, not this driver's: the per-pair
    /// pumps disarm it because a pair's completions always have their
    /// own listener, socket waiters keep it because a link or
    /// configuration event can change what they are waiting for, and
    /// the bootstrap processor's pump keeps it because it is the one
    /// that acts on those events.
    ///
    /// The listeners are armed here, against `mark`, and not inside
    /// the future this returns: an interrupt raised between the
    /// caller's last drain and its park is then already past the mark,
    /// and the wait is over before it begins. Arming at first poll
    /// instead loses that interrupt, and with `VIRTIO_RING_F_EVENT_IDX`
    /// negotiated a device whose receive ring has filled raises no
    /// second one.
    pub fn wait_for_interrupt_since(
        &self,
        pair_idx: usize,
        mark: InterfaceEventMark,
    ) -> impl Future<Output = ()> + Send + '_ {
        let pair_idx = self.normalize_pair_idx(pair_idx);
        let pair = self.queue_pairs[pair_idx]
            .interrupts
            .notified_since(mark.queue);
        let device = mark.device.map(|mark| self.interrupts.notified_since(mark));
        async move {
            let mut pair = core::pin::pin!(pair);
            let mut device = core::pin::pin!(device);
            core::future::poll_fn(|cx| {
                use core::task::Poll;
                if pair.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(());
                }
                if let Some(device) = device.as_mut().as_pin_mut()
                    && device.poll(cx).is_ready()
                {
                    return Poll::Ready(());
                }
                Poll::Pending
            })
            .await;
        }
    }

    /// Samples the event counters a queue pair's background packet pump
    /// races against: the pair's background channel and the device-wide
    /// channel.
    pub fn background_interrupt_mark(&self, pair_idx: usize) -> InterfaceEventMark {
        let pair_idx = self.normalize_pair_idx(pair_idx);
        InterfaceEventMark {
            queue: self.queue_pairs[pair_idx]
                .background_interrupts
                .generation(),
            device: Some(self.interrupts.generation()),
        }
    }

    /// Waits for progress on one queue pair's background channel past
    /// `mark`, and while `mark.device` is armed also on the device-wide
    /// channel.
    ///
    /// Background waiters are woken only when no direct foreground waiter
    /// is parked on this pair, so a parked reader on the pair's own
    /// processor drains the ring ahead of the background packet pump.
    pub fn wait_for_background_interrupt_since(
        &self,
        pair_idx: usize,
        mark: InterfaceEventMark,
    ) -> impl Future<Output = ()> + Send + '_ {
        let pair_idx = self.normalize_pair_idx(pair_idx);
        let pair = self.queue_pairs[pair_idx]
            .background_interrupts
            .notified_since(mark.queue);
        let device = mark.device.map(|mark| self.interrupts.notified_since(mark));
        async move {
            let mut pair = core::pin::pin!(pair);
            let mut device = core::pin::pin!(device);
            core::future::poll_fn(|cx| {
                use core::task::Poll;
                if pair.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(());
                }
                if let Some(device) = device.as_mut().as_pin_mut()
                    && device.poll(cx).is_ready()
                {
                    return Poll::Ready(());
                }
                Poll::Pending
            })
            .await;
        }
    }

    /// Waits for progress on one queue pair as a direct foreground drainer
    /// (suppressing the pair's background channel while parked).
    ///
    /// Registers on `direct_waiters` immediately, before returning the
    /// future, and unregisters on drop; if the last direct waiter is
    /// dropped before the device event resolves while completions remain
    /// pending, the background channel is woken so nothing is stranded.
    pub fn wait_for_direct_interrupt_since(
        &self,
        pair_idx: usize,
        mark: InterfaceEventMark,
    ) -> impl Future<Output = ()> + Send + '_ {
        let pair_idx = self.normalize_pair_idx(pair_idx);
        let pair_ref = &self.queue_pairs[pair_idx];
        pair_ref.direct_waiters.fetch_add(1, Ordering::SeqCst);
        let guard = DirectWaiterGuard {
            pair: pair_ref,
            resolved: false,
        };
        let pair = pair_ref.interrupts.notified_since(mark.queue);
        let device = mark.device.map(|mark| self.interrupts.notified_since(mark));
        async move {
            let mut guard = guard;
            let mut pair = core::pin::pin!(pair);
            let mut device = core::pin::pin!(device);
            core::future::poll_fn(|cx| {
                use core::task::Poll;
                if pair.as_mut().poll(cx).is_ready() {
                    guard.mark_resolved();
                    return Poll::Ready(());
                }
                if let Some(device) = device.as_mut().as_pin_mut()
                    && device.poll(cx).is_ready()
                {
                    guard.mark_resolved();
                    return Poll::Ready(());
                }
                Poll::Pending
            })
            .await;
            drop(guard);
        }
    }

    /// Wakes `pair_idx`'s background channel if no direct foreground waiter
    /// is parked and either ring still has pending completions.
    ///
    /// Called when a direct waiter that took foreground priority exits
    /// without draining the ring (for example because data was already
    /// queued in its shard or because its future was cancelled).
    pub fn wake_background_if_pending(&self, pair_idx: usize) {
        let pair_idx = self.normalize_pair_idx(pair_idx);
        let pair = &self.queue_pairs[pair_idx];
        if pair.direct_waiters.load(Ordering::SeqCst) == 0 && pair.has_pending_completions() {
            pair.background_interrupts.notify_all();
        }
    }

    /// Polls `pair_idx`'s rings while its owning processor is idle-polling,
    /// keeping interrupts suppressed and raising the pair's event directly
    /// without taking an interrupt.
    ///
    /// Returns `true` if a waiter was woken and the idle-poll loop should
    /// return to running tasks immediately. Non-full TX completions are
    /// reclaimed in place so they release DMA buffers (which wakes any
    /// space waiter on its own) without spuriously waking a parked reader.
    pub fn poll_pair_completions(&self, pair_idx: usize) -> bool {
        let pair_idx = self.normalize_pair_idx(pair_idx);
        let pair = &self.queue_pairs[pair_idx];
        // SAFETY: `pair` owns `rx_state` (`VirtQueue`) for the lifetime of `&self`,
        // keeping the DMA used ring resident while `poll_idle` reads it.
        if !unsafe {
            pair.rx_view
                .poll_idle(pair.rx_cursor.load(Ordering::Acquire))
        } && let Some(mut rx) = pair.rx_state.try_lock()
        {
            if !rx.rx_queue.interrupts_suppressed() {
                rx.rx_queue.suppress_interrupts();
            }
            pair.sync_rx_cursor(&rx.rx_queue);
            if rx.rx_queue.has_pending_used() {
                drop(rx);
                pair.notify_polled_completion();
                return true;
            }
        }
        // SAFETY: `pair` owns `tx_state` (`VirtQueue`) for the lifetime of `&self`,
        // keeping the DMA used ring resident while `poll_idle` reads it.
        if !unsafe {
            pair.tx_view
                .poll_idle(pair.tx_cursor.load(Ordering::Acquire))
        } && let Some(mut tx) = pair.tx_state.try_lock()
        {
            if !tx.tx_queue.interrupts_suppressed() {
                tx.tx_queue.suppress_interrupts();
            }
            if tx.tx_queue.has_pending_used() {
                let was_full = tx.ring_full;
                let reclaimed = Self::drain_tx_completions(&mut tx, usize::from(NET_QUEUE_SIZE));
                pair.sync_tx_cursor(&tx.tx_queue);
                drop(tx);
                if reclaimed.is_err() || (reclaimed.unwrap_or(0) != 0 && was_full) {
                    pair.notify_polled_completion();
                    return true;
                }
            } else {
                pair.sync_tx_cursor(&tx.tx_queue);
            }
        }
        false
    }

    /// Re-enables device interrupts on `pair_idx` under
    /// `LocalInterruptsMasked` right before its owning processor halts,
    /// fences, and re-tests both rings' used indices.
    ///
    /// Returns `true` if the processor must abort halting (either because a
    /// completion arrived across the transition — in which case waiters are
    /// notified and interrupts are re-suppressed — or because another
    /// processor currently holds a ring lock so the ring cannot be proven
    /// empty). Returns `false` only when both rings have interrupts armed
    /// and no pending completion was missed.
    pub fn prepare_pair_park(&self, pair_idx: usize) -> bool {
        let pair_idx = self.normalize_pair_idx(pair_idx);
        let pair = &self.queue_pairs[pair_idx];
        let Some(mut rx) = pair.rx_state.try_lock() else {
            return true;
        };
        if rx.rx_queue.enable_interrupts_and_check_used() {
            rx.rx_queue.suppress_interrupts();
            pair.sync_rx_cursor(&rx.rx_queue);
            drop(rx);
            pair.notify_polled_completion();
            return true;
        }
        pair.sync_rx_cursor(&rx.rx_queue);
        drop(rx);

        let Some(mut tx) = pair.tx_state.try_lock() else {
            if let Some(mut rx) = pair.rx_state.try_lock() {
                rx.rx_queue.suppress_interrupts();
                pair.sync_rx_cursor(&rx.rx_queue);
            }
            return true;
        };
        if tx.tx_queue.enable_interrupts_and_check_used() {
            tx.tx_queue.suppress_interrupts();
            pair.sync_tx_cursor(&tx.tx_queue);
            drop(tx);
            if let Some(mut rx) = pair.rx_state.try_lock() {
                rx.rx_queue.suppress_interrupts();
                pair.sync_rx_cursor(&rx.rx_queue);
            }
            pair.notify_polled_completion();
            return true;
        }
        pair.sync_tx_cursor(&tx.tx_queue);
        false
    }

    /// Suppresses device completion interrupts on `pair_idx` as its owning
    /// processor leaves a halt and re-enters active / idle-polling
    /// execution.
    pub fn suppress_pair_interrupts(&self, pair_idx: usize) {
        let pair_idx = self.normalize_pair_idx(pair_idx);
        let pair = &self.queue_pairs[pair_idx];
        if let Some(mut rx) = pair.rx_state.try_lock() {
            rx.rx_queue.suppress_interrupts();
            pair.sync_rx_cursor(&rx.rx_queue);
        }
        if let Some(mut tx) = pair.tx_state.try_lock() {
            tx.tx_queue.suppress_interrupts();
            pair.sync_tx_cursor(&tx.tx_queue);
        }
    }

    /// Re-enables device completion interrupts on `pair_idx` and wakes
    /// waiters if any completion arrived while interrupts were suppressed.
    ///
    /// Called during processor offline hand-off so a pair moved to another
    /// processor or stopped from being live never stays suppressed with no
    /// processor polling it.
    pub fn enable_pair_interrupts(&self, pair_idx: usize) {
        let pair_idx = self.normalize_pair_idx(pair_idx);
        let pair = &self.queue_pairs[pair_idx];
        let rx_pending = {
            let mut rx = pair.rx_state.lock();
            let pending = rx.rx_queue.enable_interrupts_and_check_used();
            pair.sync_rx_cursor(&rx.rx_queue);
            pending
        };
        let tx_pending = {
            let mut tx = pair.tx_state.lock();
            let pending = tx.tx_queue.enable_interrupts_and_check_used();
            pair.sync_tx_cursor(&tx.tx_queue);
            pending
        };
        if rx_pending || tx_pending {
            pair.notify_polled_completion();
        }
    }

    fn repost_returned_rx_buffers(
        &self,
        pair_idx: usize,
        state: &mut NetRxState<T>,
    ) -> IoResult<usize> {
        let returned = &self.queue_pairs[pair_idx].rx_returned;
        let mut slots = returned.slots.lock();
        if slots.is_empty() {
            return Ok(0);
        }
        let mut count = 0usize;
        while let Some(slot_index) = slots.pop() {
            self.repost_rx_buffer_deferred(pair_idx, state, slot_index)?;
            count += 1;
        }
        Ok(count)
    }

    fn repost_rx_buffer_deferred(
        &self,
        pair_idx: usize,
        state: &mut NetRxState<T>,
        slot_index: u16,
    ) -> IoResult<()> {
        let slot = usize::from(slot_index);
        assert!(
            !state.rx_in_device.get(slot),
            "virtio net RX buffer was reposted while still owned by the device"
        );
        // SAFETY: the assertion above proves the device has returned
        // this slot, and the caller holds the receive state, so the
        // driver is the only writer until it is made available again.
        let buffer = unsafe { &mut *self.queue_pairs[pair_idx].rx_slots[slot].buffer_ptr() };
        let token = state
            .rx_queue
            .submit_output_deferred(&self.transport, buffer)?;
        state.rx_slot_for_token[usize::from(token)] = slot_index;
        state.rx_post_position[usize::from(token)] = state.rx_next_post_position;
        state.rx_next_post_position += 1;
        state.rx_in_device.set(slot);
        Ok(())
    }

    /// Resolves a completed descriptor identifier back to the receive
    /// slot it was carrying and marks that slot as driver-owned again.
    /// Also reports the available-ring position the slot was posted at,
    /// which is what orders the buffers of a mergeable chain.
    fn complete_rx_slot(state: &mut NetRxState<T>, token: u16) -> (u16, u64) {
        let slot_index = *state
            .rx_slot_for_token
            .get(usize::from(token))
            .unwrap_or_else(|| panic!("virtio net RX completion named unknown descriptor {token}"));
        let position = state.rx_post_position[usize::from(token)];
        let slot = usize::from(slot_index);
        assert!(
            state.rx_in_device.get(slot),
            "virtio net RX completion referenced an idle slot {slot_index}"
        );
        state.rx_in_device.clear(slot);
        (slot_index, position)
    }

    fn drain_tx_completions(state: &mut NetTxState<T>, budget: usize) -> IoResult<usize> {
        let mut completed = 0usize;
        while completed < budget {
            let Some(token) = state.tx_queue.pop_used()? else {
                break;
            };
            let token_index = usize::from(token);
            assert!(
                state.tx_in_flight.get(token_index),
                "virtio net TX completion referenced idle descriptor {token}"
            );
            state.tx_in_flight.clear(token_index);
            // The device is done reading this chain, so whatever
            // scatter payload it pointed at is free to go.
            state.tx_payloads[token_index] = None;
            completed += 1;
        }
        if completed != 0 {
            state.ring_full = false;
        }
        Ok(completed)
    }
}

impl<T: VirtioTransport> Drop for VirtioNetDevice<T> {
    fn drop(&mut self) {
        // The driver owns the transport, so releasing the device-side
        // queues belongs here rather than inside the queue: a queue has
        // no way to reach the register that resets it.
        for pair in self.queue_pairs.iter_mut() {
            pair.rx_state.get_mut().rx_queue.shutdown(&self.transport);
            pair.tx_state.get_mut().tx_queue.shutdown(&self.transport);
        }
        if let Some(control) = self.control.as_mut() {
            control.get_mut().queue.shutdown(&self.transport);
        }
    }
}

impl DescriptorBitSet {
    fn new(bits: usize) -> Self {
        assert!(
            bits <= usize::from(NET_QUEUE_SIZE),
            "virtio descriptor bitset exceeds net queue capacity"
        );
        Self {
            words: [0; DESCRIPTOR_BITSET_WORDS],
            bits,
        }
    }

    fn get(&self, bit: usize) -> bool {
        let (word, mask) = self.word_mask(bit);
        self.words[word] & mask != 0
    }

    fn set(&mut self, bit: usize) {
        let (word, mask) = self.word_mask(bit);
        self.words[word] |= mask;
    }

    fn clear(&mut self, bit: usize) {
        let (word, mask) = self.word_mask(bit);
        self.words[word] &= !mask;
    }

    fn word_mask(&self, bit: usize) -> (usize, usize) {
        assert!(
            bit < self.bits,
            "virtio descriptor bit {bit} is outside bitset"
        );
        let word = bit / usize::BITS as usize;
        let shift = bit % usize::BITS as usize;
        (word, 1usize << shift)
    }
}

fn read_max_virtqueue_pairs<T: VirtioTransport>(transport: &T) -> u16 {
    transport.read_config_u16(NET_CONFIG_MAX_VIRTQUEUE_PAIRS_OFFSET)
}

/// The queue-pair count the device advertises, which places the control
/// queue at `2 * pairs` (virtio 1.2 §5.1.2).
fn device_max_pairs<T: VirtioTransport>(transport: &T, features: NegotiatedFeatures) -> u16 {
    if features.device(NET_FEATURE_MQ) {
        read_max_virtqueue_pairs(transport).max(1)
    } else {
        1
    }
}

/// `rss_max_key_size`, `rss_max_indirection_table_length` and
/// `supported_hash_types`, read as one dword each so the transport's
/// aligned config accessors cover them.
fn read_rss_limits<T: VirtioTransport>(transport: &T) -> RssLimits {
    // The three fields straddle one aligned dword: `duplex` at 16,
    // `rss_max_key_size` at 17, and the table length at 18..20.
    let word = transport
        .read_config_u32(NET_CONFIG_DUPLEX_OFFSET)
        .to_le_bytes();
    let key_index = NET_CONFIG_RSS_MAX_KEY_SIZE_OFFSET - NET_CONFIG_DUPLEX_OFFSET;
    let table_index = NET_CONFIG_RSS_MAX_TABLE_LEN_OFFSET - NET_CONFIG_DUPLEX_OFFSET;
    RssLimits {
        max_key_bytes: usize::from(word[key_index]),
        max_table_len: usize::from(u16::from_le_bytes([
            word[table_index],
            word[table_index + 1],
        ])),
        supported_hash_types: transport.read_config_u32(NET_CONFIG_SUPPORTED_HASH_TYPES_OFFSET),
    }
}

/// What a device says it can do about receive-side scaling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RssLimits {
    max_key_bytes: usize,
    max_table_len: usize,
    supported_hash_types: u32,
}

impl RssLimits {
    /// Whether the device can be programmed with the table and key this
    /// driver's own demux is defined in terms of.
    ///
    /// A device that cannot is not steered at all: half-programming it
    /// would put a flow on a queue whose processor does not own the
    /// socket, which is worse than the extra hop.
    const fn accepts_our_table(self) -> bool {
        self.max_key_bytes >= RSS_KEY_BYTES
            && self.max_table_len >= RSS_INDIRECTION_ENTRIES
            && self.supported_hash_types & NET_RSS_HASH_TYPES == NET_RSS_HASH_TYPES
    }
}

fn read_mac_address<T: VirtioTransport>(transport: &T) -> [u8; 6] {
    // The address ends at byte 6, so its last two bytes are read as a
    // half word: a device that offers MAC and nothing past it sizes its
    // configuration structure to six bytes and answers the dword at 4
    // with all-ones.
    let low = transport.read_config_u32(0).to_le_bytes();
    let high = transport.read_config_u16(4).to_le_bytes();
    [low[0], low[1], low[2], low[3], high[0], high[1]]
}

/// Reads `status` out of the virtio-net configuration space. A device
/// without VIRTIO_NET_F_STATUS keeps no link status there and is always
/// treated as up.
fn read_link_up<T: VirtioTransport>(transport: &T, features: NegotiatedFeatures) -> bool {
    if !features.device(NET_FEATURE_STATUS) {
        return true;
    }
    transport.read_config_u16(NET_CONFIG_STATUS_OFFSET) & NET_STATUS_LINK_UP != 0
}

/// What the configuration space says about the frames the device carries
/// and how it steers receives, derived once for bring-up and again for a
/// re-initialisation, which compares the two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WireConfig {
    /// The largest Ethernet frame: the device's MTU and the link header.
    max_frame_len: usize,
    /// Whether `max_frame_len` came from a negotiated `VIRTIO_NET_F_MTU`
    /// with a nonzero configuration value, rather than falling back to
    /// `DEFAULT_IP_MTU`.
    mtu_negotiated: bool,
    /// The receive-side scaling limits the device reported, present only
    /// when `VIRTIO_NET_F_RSS` was negotiated *and* the device can hold
    /// the table and key this driver's demux is defined in terms of.
    rss: Option<RssLimits>,
}

/// Reads the wire configuration, or `None` when the MTU leaves no room
/// for the link header in a `usize`.
fn read_wire_config<T: VirtioTransport>(
    transport: &T,
    features: NegotiatedFeatures,
) -> Option<WireConfig> {
    let (mtu, mtu_negotiated) = read_mtu(transport, features);
    let max_frame_len = mtu.checked_add(ETH_HEADER_LEN)?;
    // A device that cannot hold the table and key this driver's demux is
    // defined in terms of is left unsteered rather than half-programmed.
    let rss = features
        .device(NET_FEATURE_RSS)
        .then(|| read_rss_limits(transport))
        .filter(|limits| limits.accepts_our_table());
    Some(WireConfig {
        max_frame_len,
        mtu_negotiated,
        rss,
    })
}

fn read_mtu<T: VirtioTransport>(transport: &T, features: NegotiatedFeatures) -> (usize, bool) {
    if !features.device(NET_FEATURE_MTU) {
        return (DEFAULT_IP_MTU, false);
    }

    let mtu = usize::from(transport.read_config_u16(NET_CONFIG_MTU_OFFSET));
    if mtu == 0 {
        return (DEFAULT_IP_MTU, false);
    }
    (mtu, true)
}

/// The transmit slot a descriptor identifier owns, out of the slab that
/// holds one fixed-width slot per identifier.
fn tx_slot_buffer(buffers: &mut [u8], buffer_len: usize, token_index: usize) -> &mut [u8] {
    let start = token_index
        .checked_mul(buffer_len)
        .unwrap_or_else(|| panic!("virtio net TX token {token_index} buffer offset overflowed"));
    let end = start
        .checked_add(buffer_len)
        .unwrap_or_else(|| panic!("virtio net TX token {token_index} buffer end overflowed"));
    buffers
        .get_mut(start..end)
        .unwrap_or_else(|| panic!("virtio net TX token {token_index} is outside the buffer slab"))
}

/// Writes the virtio-net header for one transmit frame followed by the
/// frame bytes themselves, and returns the total slot bytes used.
///
/// `frame` is the whole wire frame on the copying path and only the
/// replicated header prefix on the scatter path; either way the
/// virtio-net header in front of it describes the complete frame,
/// including the segmentation metadata the device splits it by.
fn write_tx_payload(
    buffer: &mut [u8],
    header_len: usize,
    frame: &[u8],
    checksum: Option<TxChecksumMeta>,
    gso: Option<TxGsoMeta>,
) -> IoResult<usize> {
    let payload_len = header_len
        .checked_add(frame.len())
        .ok_or(IoError::DeviceFault)?;
    if payload_len > buffer.len() {
        return Err(IoError::InvalidBufferLength {
            required_multiple: 1,
            actual: frame.len(),
        });
    }

    // Slots are reused across frames with different offload needs, so the
    // header is rewritten every submission: NEEDS_CSUM with the frame's
    // csum_start/csum_offset (and GSO fields when segmenting), or all-zero
    // "no offload".
    buffer[..header_len].fill(0);
    if let Some(meta) = checksum {
        buffer[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
        buffer[6..8].copy_from_slice(&meta.start.to_le_bytes());
        buffer[8..10].copy_from_slice(&meta.offset.to_le_bytes());
    }
    buffer[1] = match gso {
        None => VIRTIO_NET_HDR_GSO_NONE,
        Some(meta) => {
            assert!(
                checksum.is_some(),
                "GSO transmit requires transmit checksum offload"
            );
            buffer[2..4].copy_from_slice(&meta.hdr_len.to_le_bytes());
            buffer[4..6].copy_from_slice(&meta.mss.to_le_bytes());
            let family = if meta.ipv6 {
                VIRTIO_NET_HDR_GSO_TCPV6
            } else {
                VIRTIO_NET_HDR_GSO_TCPV4
            };
            if meta.ecn {
                family | VIRTIO_NET_HDR_GSO_ECN
            } else {
                family
            }
        }
    };
    buffer[header_len..payload_len].copy_from_slice(frame);
    Ok(payload_len)
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use core::mem::size_of;

    use bytes::Bytes;
    use helios_netstack::RxChecksumReport;

    use super::{
        DescriptorBitSet, ETH_HEADER_LEN, MAX_LARGE_RECEIVE_FRAME_BYTES,
        MAX_SEGMENTED_TRANSMIT_FRAME_BYTES, NET_CONFIG_MAX_VIRTQUEUE_PAIRS_OFFSET,
        NET_CONFIG_MTU_OFFSET, NET_CONFIG_STATUS_OFFSET, NET_FEATURE_CSUM, NET_FEATURE_CTRL_VQ,
        NET_FEATURE_GUEST_CSUM, NET_FEATURE_GUEST_ECN, NET_FEATURE_GUEST_TSO4,
        NET_FEATURE_GUEST_TSO6, NET_FEATURE_GUEST_UFO, NET_FEATURE_HOST_ECN, NET_FEATURE_HOST_TSO4,
        NET_FEATURE_HOST_TSO6, NET_FEATURE_MQ, NET_FEATURE_MRG_RXBUF, NET_FEATURE_MTU,
        NET_FEATURE_STATUS, NET_STATUS_LINK_UP, QueuePairBudget, RX_PAGE_BYTES, RxFrame,
        RxReassemblyPool, TxChecksumMeta, TxGsoMeta, VIRTIO_NET_HDR_F_DATA_VALID,
        VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4, VirtioNetDevice, VirtioNetHeader,
        read_max_virtqueue_pairs, write_tx_payload,
    };
    use crate::features::RenegotiateError;
    use crate::resume::{DeviceReset, QuiesceError, ReinitError};
    use crate::testing::{Allocation, FakeTransport, FakeTransportConfig, Lifetime, WindowDmaPool};
    use crate::transport::{DeviceType, VirtioFeatures};
    use helios_hal::cpu::ProcessorId;
    use helios_hal::dma::DmaBuffer;
    use helios_hal::io::IoError;
    use helios_hal::iommu::DmaAccess;
    use helios_netstack::LinkState;

    /// One receive completion the fake device hands the driver: the
    /// virtio-net header it writes in front of the frame (head buffers
    /// only) and the frame bytes that follow.
    struct DeviceRxBuffer<'a> {
        header: Option<RxDeviceHeader>,
        payload: &'a [u8],
    }

    #[derive(Clone, Copy, Default)]
    struct RxDeviceHeader {
        flags: u8,
        gso_type: u8,
        gso_size: u16,
        csum_start: u16,
        csum_offset: u16,
        num_buffers: u16,
    }

    /// A driver bound to a fake device, plus the device-side moves the
    /// receive tests need: filling posted buffers and completing them.
    struct NetHarness {
        device: VirtioNetDevice<FakeTransport>,
    }

    impl NetHarness {
        fn new(offered_features: u64) -> Self {
            Self::with_config(offered_features, |_| {})
        }

        fn with_config(offered_features: u64, configure: impl FnOnce(&FakeTransport)) -> Self {
            let transport = FakeTransport::new(FakeTransportConfig {
                device_type: DeviceType::Network,
                offered_features: VirtioFeatures::VERSION_1.bits() | offered_features,
                queue_size: 8,
                supports_queue_reset: false,
                absent_queues: &[],
            });
            configure(&transport);
            Self {
                device: VirtioNetDevice::new(
                    transport,
                    QueuePairBudget::new(usize::from(super::NET_MAX_QUEUE_PAIRS)),
                )
                .expect("fake virtio-net should initialize"),
            }
        }

        /// Writes one buffer of a receive frame into the slot the driver
        /// posted at descriptor `token` and completes that descriptor,
        /// exactly as a device filling made-available buffers would.
        fn complete_rx(&self, token: u16, buffer: DeviceRxBuffer<'_>) {
            let pair = &self.device.queue_pairs[0];
            let state = pair
                .rx_state
                .try_lock()
                .expect("test receive state is uncontended");
            let slot = usize::from(state.rx_slot_for_token[usize::from(token)]);
            // SAFETY: this stands in for the device writing the buffer
            // it was given, which is the one moment the driver is not
            // touching the slot; the receive state is held for the
            // duration.
            let target = unsafe { &mut *pair.rx_slots[slot].buffer_ptr() };
            let header_len = self.device.header_len;
            let written = match buffer.header {
                Some(header) => {
                    target[..header_len].fill(0);
                    target[0] = header.flags;
                    target[1] = header.gso_type;
                    target[4..6].copy_from_slice(&header.gso_size.to_le_bytes());
                    target[6..8].copy_from_slice(&header.csum_start.to_le_bytes());
                    target[8..10].copy_from_slice(&header.csum_offset.to_le_bytes());
                    target[10..12].copy_from_slice(&header.num_buffers.to_le_bytes());
                    target[header_len..header_len + buffer.payload.len()]
                        .copy_from_slice(buffer.payload);
                    header_len + buffer.payload.len()
                }
                None => {
                    target[..buffer.payload.len()].copy_from_slice(buffer.payload);
                    buffer.payload.len()
                }
            };
            state
                .rx_queue
                .device_complete(token, u32::try_from(written).expect("test length fits"));
        }

        /// Completes one frame as `parts.len()` mergeable buffers,
        /// starting at descriptor `first_token` and continuing through
        /// consecutive descriptors, exactly as a device filling a chain
        /// out of the buffers it was given would.
        fn complete_chain(&self, first_token: u16, header: RxDeviceHeader, parts: &[&[u8]]) {
            let header = RxDeviceHeader {
                num_buffers: u16::try_from(parts.len()).expect("test chain length fits"),
                ..header
            };
            self.complete_rx(
                first_token,
                DeviceRxBuffer {
                    header: Some(header),
                    payload: parts[0],
                },
            );
            for (index, part) in parts.iter().enumerate().skip(1) {
                self.complete_rx(
                    first_token + u16::try_from(index).expect("test chain length fits"),
                    DeviceRxBuffer {
                        header: None,
                        payload: part,
                    },
                );
            }
        }

        /// Delivers one frame as `parts.len()` mergeable buffers and
        /// returns what the driver made of it.
        fn deliver_chain(
            &self,
            first_token: u16,
            header: RxDeviceHeader,
            parts: &[&[u8]],
        ) -> Result<Option<RxFrame>, helios_hal::io::IoError> {
            self.complete_chain(first_token, header, parts);
            self.receive()
        }

        /// The first queue pair's reassembly pool. Merging is negotiated
        /// in every test that reaches for it, so its absence is a
        /// broken test rather than a device without the feature.
        fn reassembly_pool(&self) -> &RxReassemblyPool {
            self.device.queue_pairs[0]
                .rx_reassembly
                .as_ref()
                .expect("mergeable receive buffers build a reassembly pool")
        }

        /// Reassembly buffers no frame is holding. The pool refuses to
        /// start a chain once this reaches zero, so it is what a leak
        /// shows up in.
        fn free_reassembly_buffers(&self) -> usize {
            self.reassembly_pool().free.slots.lock().len()
        }

        /// Drains one frame and keeps it, the way a stack that held on
        /// to its bytes would: the clone shares the frame's owner, so
        /// the receive slot or reassembly buffer under it stays out of
        /// the device's hands until the test drops what this returns.
        fn receive(&self) -> Result<Option<RxFrame>, helios_hal::io::IoError> {
            let mut kept = None;
            let drain = self
                .device
                .try_receive_frames_immediate_on_pair(0, 1, |frame| {
                    assert!(kept.is_none(), "a one-frame drain lent a second frame");
                    kept = Some(frame.clone());
                })
                .expect("the receive ring is uncontended in tests");
            assert!(drain.received <= 1);
            if let Some(error) = drain.refusal {
                assert_eq!(
                    drain.received, 0,
                    "a one-frame drain stops on its first frame, so a refusal \
                     it reports carries none"
                );
                return Err(error);
            }
            Ok(kept)
        }
    }

    /// The driver refuses a frame it cannot account for by faulting the
    /// device rather than by delivering something it made up.
    fn expect_device_fault(result: Result<Option<RxFrame>, helios_hal::io::IoError>) {
        match result {
            Err(helios_hal::io::IoError::DeviceFault) => {}
            Err(error) => panic!("expected a device fault, got {error:?}"),
            Ok(frame) => panic!(
                "expected a device fault, got a {:?}-byte frame",
                frame.map(|frame| frame.bytes.len())
            ),
        }
    }

    const RECEIVE_OFFLOAD_FEATURES: u64 = NET_FEATURE_GUEST_CSUM
        | NET_FEATURE_GUEST_TSO4
        | NET_FEATURE_GUEST_TSO6
        | NET_FEATURE_GUEST_ECN
        | NET_FEATURE_GUEST_UFO
        | NET_FEATURE_MRG_RXBUF;

    /// A device offering the transmit segmentation families gets them,
    /// gets the ECN modifier that rides on them, and reports both to
    /// the network stack — including the oversized frame ceiling that
    /// makes segmentation worth anything.
    #[test]
    fn offered_transmit_segmentation_is_negotiated_and_published() {
        let harness = NetHarness::new(
            NET_FEATURE_CSUM | NET_FEATURE_HOST_TSO4 | NET_FEATURE_HOST_TSO6 | NET_FEATURE_HOST_ECN,
        );
        let features = harness.device.features();

        assert!(features.device(NET_FEATURE_HOST_TSO4));
        assert!(features.device(NET_FEATURE_HOST_TSO6));
        assert!(features.device(NET_FEATURE_HOST_ECN));
        assert!(harness.device.tso_negotiated(false));
        assert!(harness.device.tso_negotiated(true));
        assert!(harness.device.tso_ecn_negotiated());

        let capabilities = harness.device.interface_capabilities();
        assert!(capabilities.segmentation.tx_tcp_ipv4);
        assert!(capabilities.segmentation.tx_tcp_ipv6);
        assert!(capabilities.segmentation.tx_tcp_ecn);
        assert_eq!(
            capabilities.segmentation.max_tx_frame_bytes,
            MAX_SEGMENTED_TRANSMIT_FRAME_BYTES
        );
        assert!(capabilities.segmentation.max_tx_frame_bytes > capabilities.max_frame_len);
    }

    /// Transmit segmentation needs the device to finish each segment's
    /// checksum, so a device offering TSO without CSUM gets neither the
    /// families nor the oversized frame ceiling.
    #[test]
    fn transmit_segmentation_is_refused_without_transmit_checksum() {
        let harness = NetHarness::new(NET_FEATURE_HOST_TSO4 | NET_FEATURE_HOST_TSO6);

        assert!(!harness.device.features().device(NET_FEATURE_HOST_TSO4));
        assert!(!harness.device.features().device(NET_FEATURE_HOST_TSO6));
        assert!(!harness.device.tso_negotiated(false));
        let capabilities = harness.device.interface_capabilities();
        assert!(!capabilities.segmentation.tx_tcp_ipv4);
        assert_eq!(
            capabilities.segmentation.max_tx_frame_bytes,
            capabilities.max_frame_len
        );
    }

    /// ECN is a modifier on a transmit segmentation type, so a device
    /// offering it without a TSO family must not have it accepted.
    #[test]
    fn host_ecn_is_refused_without_a_transmit_segmentation_family() {
        let harness = NetHarness::new(NET_FEATURE_CSUM | NET_FEATURE_HOST_ECN);

        assert!(!harness.device.features().device(NET_FEATURE_HOST_ECN));
        assert!(!harness.device.tso_ecn_negotiated());
    }

    #[test]
    fn every_offered_receive_offload_is_negotiated() {
        let harness = NetHarness::new(RECEIVE_OFFLOAD_FEATURES);
        let features = harness.device.features();

        assert!(features.device(NET_FEATURE_GUEST_CSUM));
        assert!(features.device(NET_FEATURE_GUEST_TSO4));
        assert!(features.device(NET_FEATURE_GUEST_TSO6));
        assert!(features.device(NET_FEATURE_GUEST_ECN));
        assert!(features.device(NET_FEATURE_GUEST_UFO));
        assert!(features.device(NET_FEATURE_MRG_RXBUF));
        assert!(harness.device.guest_checksum_negotiated());
        assert!(harness.device.mergeable_rx_buffers());
        assert!(harness.device.large_receive_negotiated(false));
        assert!(harness.device.large_receive_negotiated(true));
        // Mergeable buffers are what make a page-granular receive slot
        // enough for a frame the device coalesced out of many segments.
        assert_eq!(harness.device.rx_buffer_len, RX_PAGE_BYTES);
        assert_eq!(
            harness.device.max_receive_frame_len(),
            MAX_LARGE_RECEIVE_FRAME_BYTES
        );
        assert_eq!(harness.device.max_frame_len(), 1500 + ETH_HEADER_LEN);
    }

    /// Receive segmentation needs somewhere to put a 64 KiB frame. With
    /// page-granular slots that is mergeable buffers, so a device that
    /// offers segmentation without merging gets neither.
    #[test]
    fn receive_segmentation_is_refused_without_mergeable_buffers() {
        let harness = NetHarness::new(
            NET_FEATURE_GUEST_CSUM | NET_FEATURE_GUEST_TSO4 | NET_FEATURE_GUEST_TSO6,
        );
        let features = harness.device.features();

        assert!(features.device(NET_FEATURE_GUEST_CSUM));
        assert!(!features.device(NET_FEATURE_GUEST_TSO4));
        assert!(!features.device(NET_FEATURE_GUEST_TSO6));
        assert!(!harness.device.large_receive_negotiated(false));
        // Without merging every frame has to fit one slot whole.
        assert_eq!(harness.device.rx_buffer_len, RX_PAGE_BYTES);
        assert_eq!(
            harness.device.max_receive_frame_len(),
            1500 + ETH_HEADER_LEN
        );
    }

    /// ECN is a modifier on a segmentation type, so a device offering it
    /// without a TCP segmentation family must not have it accepted.
    #[test]
    fn guest_ecn_is_refused_without_a_tcp_segmentation_family() {
        let harness = NetHarness::new(
            NET_FEATURE_GUEST_CSUM
                | NET_FEATURE_MRG_RXBUF
                | NET_FEATURE_GUEST_ECN
                | NET_FEATURE_GUEST_UFO,
        );
        let features = harness.device.features();

        assert!(features.device(NET_FEATURE_GUEST_UFO));
        assert!(!features.device(NET_FEATURE_GUEST_ECN));
    }

    /// The receive offloads must not be claimed to a device that never
    /// offered them.
    #[test]
    fn receive_offloads_are_not_claimed_to_a_device_without_them() {
        let harness = NetHarness::new(0);
        let features = harness.device.features();

        assert!(!features.device(NET_FEATURE_GUEST_CSUM));
        assert!(!features.device(NET_FEATURE_MRG_RXBUF));
        assert!(!harness.device.guest_checksum_negotiated());
        assert!(!harness.device.mergeable_rx_buffers());
    }

    /// Every receive slot, the transmit slab and the control buffers are
    /// resident device memory asked for at bring-up, each with the one
    /// direction the device moves it; a transmit payload is per-request
    /// memory the device only reads.
    #[test]
    fn slots_are_resident_and_a_transmit_payload_is_read_only_and_elastic() {
        let pool = WindowDmaPool::new(4 << 20);
        let transport = FakeTransport::with_dma(
            FakeTransportConfig {
                device_type: DeviceType::Network,
                offered_features: VirtioFeatures::VERSION_1.bits(),
                queue_size: 8,
                supports_queue_reset: false,
                absent_queues: &[],
            },
            pool.clone(),
        );
        let device = VirtioNetDevice::new(transport, QueuePairBudget::new(1))
            .expect("fake virtio-net should initialize");

        let bring_up = pool.allocations();
        assert!(
            bring_up
                .iter()
                .all(|allocation| allocation.lifetime == Lifetime::Resident),
            "bring-up allocates only resident memory: {bring_up:?}"
        );
        let slots = |access| {
            bring_up
                .iter()
                .filter(|allocation| {
                    allocation.access == access && allocation.bytes == device.rx_buffer_len
                })
                .count()
        };
        assert_eq!(
            slots(DmaAccess::WRITE),
            8,
            "one write-only receive slot per ring entry"
        );
        let tx_slab_bytes = DmaBuffer::len(&device.queue_pairs[0].tx_state.lock().tx_buffers);
        assert_eq!(
            bring_up
                .iter()
                .filter(|allocation| allocation.access == DmaAccess::READ
                    && allocation.bytes == tx_slab_bytes)
                .count(),
            1,
            "one read-only transmit slab"
        );

        let _payload = device
            .transmit_payload(2048)
            .expect("the device allocates a payload buffer");
        assert_eq!(
            pool.allocations().last(),
            Some(&Allocation {
                lifetime: Lifetime::PerRequest,
                access: DmaAccess::READ,
                bytes: 2048,
            })
        );
    }

    /// A frame that fits one buffer is handed over as a borrow of the
    /// receive slot the device wrote it into — no copy, and the slot
    /// stays out of the ring until the frame is dropped.
    #[test]
    fn a_single_buffer_frame_borrows_its_receive_slot() {
        let harness = NetHarness::new(RECEIVE_OFFLOAD_FEATURES);
        let payload: Vec<u8> = (0..512_u32).map(|index| index as u8).collect();

        let frame = harness
            .deliver_chain(0, RxDeviceHeader::default(), &[&payload])
            .expect("a well-formed frame is accepted")
            .expect("the driver should deliver the frame");

        assert_eq!(frame.bytes.as_ref(), payload.as_slice());
        let slot_start = harness.device.queue_pairs[0].rx_slots[0]
            .buffer()
            .as_ptr()
            .addr();
        assert_eq!(
            frame.bytes.as_ptr().addr(),
            slot_start + harness.device.header_len,
            "a single-buffer frame must borrow the slot rather than copy out of it"
        );
    }

    /// A mergeable chain is assembled in the order the buffers were made
    /// available, across any number of buffers.
    #[test]
    fn a_mergeable_chain_is_assembled_across_buffers() {
        for parts in [2_usize, 3] {
            let harness = NetHarness::new(RECEIVE_OFFLOAD_FEATURES);
            let head: Vec<u8> = vec![0xa1; 4000];
            let tails: Vec<Vec<u8>> = (1..parts)
                .map(|index| vec![0xb0 + index as u8; 3000])
                .collect();
            let mut buffers: Vec<&[u8]> = vec![head.as_slice()];
            buffers.extend(tails.iter().map(Vec::as_slice));
            let mut expected: Vec<u8> = Vec::new();
            for buffer in &buffers {
                expected.extend_from_slice(buffer);
            }

            let frame = harness
                .deliver_chain(0, RxDeviceHeader::default(), &buffers)
                .expect("a well-formed chain is accepted")
                .expect("the driver should deliver the assembled frame");

            assert_eq!(frame.bytes.len(), expected.len());
            assert_eq!(frame.bytes.as_ref(), expected.as_slice());
        }
    }

    /// Every buffer of an assembled chain goes back to the device, so a
    /// chained frame does not leak receive slots.
    #[test]
    fn an_assembled_chain_reposts_every_buffer() {
        let harness = NetHarness::new(RECEIVE_OFFLOAD_FEATURES);
        let head = vec![0x11_u8; 4000];
        let tail = vec![0x22_u8; 1000];

        let frame = harness
            .deliver_chain(0, RxDeviceHeader::default(), &[&head, &tail])
            .expect("a well-formed chain is accepted")
            .expect("the driver should deliver the assembled frame");
        drop(frame);
        harness.receive().expect("an empty ring is not an error");

        let state = harness.device.queue_pairs[0]
            .rx_state
            .try_lock()
            .expect("test receive state is uncontended");
        assert_eq!(
            state.rx_queue.available_descriptors(),
            0,
            "every receive slot must be back in the device's hands"
        );
    }

    /// Completes one single-buffer frame per payload on consecutive
    /// descriptors from zero, the order a device fills a ring in.
    fn complete_frames(harness: &NetHarness, payloads: &[&[u8]]) {
        for (token, payload) in payloads.iter().enumerate() {
            harness.complete_chain(
                u16::try_from(token).expect("test token fits"),
                RxDeviceHeader::default(),
                &[payload],
            );
        }
    }

    /// A frame reaches the sink while the drain still holds its pair,
    /// so a second drainer of the same pair is turned away for as long
    /// as the first is delivering, and nothing it could take can
    /// overtake the frames in front of it. The frames arrive in ring
    /// order, and every slot they borrowed is back with the device by
    /// the time the drain lets go.
    #[test]
    fn a_second_drainer_is_turned_away_while_the_first_delivers() {
        let harness = NetHarness::new(RECEIVE_OFFLOAD_FEATURES);
        let payloads: [&[u8]; 3] = [&[0xa0; 64], &[0xa1; 64], &[0xa2; 64]];
        complete_frames(&harness, &payloads);

        let mut delivered = Vec::new();
        let drain = harness
            .device
            .try_receive_frames_immediate_on_pair(0, 8, |frame| {
                let second = harness
                    .device
                    .try_receive_frames_immediate_on_pair(0, 8, |_| {
                        panic!("a second drainer took a frame from a held pair")
                    });
                assert!(
                    second.is_none(),
                    "a second drainer entered the pair while the first was delivering"
                );
                delivered.push(frame.bytes.as_ref()[0]);
            })
            .expect("the receive ring is uncontended before the drain");

        assert_eq!(drain.received, payloads.len());
        assert!(drain.refusal.is_none());
        assert_eq!(delivered, [0xa0, 0xa1, 0xa2], "frames left in ring order");
        let state = harness.device.queue_pairs[0]
            .rx_state
            .try_lock()
            .expect("the drain released the pair");
        assert_eq!(
            state.rx_queue.available_descriptors(),
            0,
            "every slot the drain lent is back in the device's hands"
        );
    }

    /// A drain that lets go of its pair with completions still on the
    /// ring wakes the pair's waiters, because a drainer it turned away
    /// is parked on that channel and the device raises nothing further
    /// for entries it has already published. A drain that empties the
    /// ring wakes nobody, and neither counts as a device interrupt.
    #[test]
    fn a_drain_that_leaves_completions_behind_wakes_the_pair() {
        let harness = NetHarness::new(RECEIVE_OFFLOAD_FEATURES);
        let payloads: [&[u8]; 3] = [&[0xb0; 64], &[0xb1; 64], &[0xb2; 64]];
        complete_frames(&harness, &payloads);
        let pair = &harness.device.queue_pairs[0];
        let generation = pair.interrupts.generation();
        let interrupts = harness.device.queue_interrupts(0);

        let drain = harness
            .device
            .try_receive_frames_immediate_on_pair(0, 2, |_| {})
            .expect("the receive ring is uncontended");
        assert_eq!(drain.received, 2);
        assert_eq!(
            pair.interrupts.generation(),
            generation + 1,
            "a drain that stopped at its budget announces what it left"
        );

        let drain = harness
            .device
            .try_receive_frames_immediate_on_pair(0, 8, |_| {})
            .expect("the receive ring is uncontended");
        assert_eq!(drain.received, 1);
        assert_eq!(
            pair.interrupts.generation(),
            generation + 1,
            "a drain that emptied the ring has nothing to announce"
        );
        assert_eq!(harness.device.queue_interrupts(0), interrupts);
    }

    /// Exhausting the reassembly pool stalls receive until delivered
    /// frames are dropped and release their buffers back to the pool.
    #[test]
    fn reassembly_pool_exhaustion_stalls_and_recovers() {
        let harness = NetHarness::new(RECEIVE_OFFLOAD_FEATURES);
        assert_eq!(harness.device.rx_pool_free(0), 2);
        assert_eq!(harness.device.rx_pool_stalls(0), 0);

        let head = vec![0x11_u8; 4000];
        let tail = vec![0x22_u8; 1000];

        let frame1 = harness
            .deliver_chain(0, RxDeviceHeader::default(), &[&head, &tail])
            .expect("a well-formed chain is accepted")
            .expect("the driver should deliver the assembled frame");
        assert_eq!(harness.device.rx_pool_free(0), 1);

        let frame2 = harness
            .deliver_chain(2, RxDeviceHeader::default(), &[&head, &tail])
            .expect("a well-formed chain is accepted")
            .expect("the driver should deliver the assembled frame");
        assert_eq!(harness.device.rx_pool_free(0), 0);

        harness.complete_rx(
            4,
            DeviceRxBuffer {
                header: Some(RxDeviceHeader {
                    num_buffers: 2,
                    ..RxDeviceHeader::default()
                }),
                payload: &head,
            },
        );

        let stalled = harness.receive().expect("stalled receive should not error");
        assert!(stalled.is_none());
        assert_eq!(harness.device.rx_pool_stalls(0), 1);
        assert_eq!(harness.device.rx_pool_free(0), 0);

        drop(frame1);
        drop(frame2);
        assert_eq!(harness.device.rx_pool_free(0), 2);
    }

    /// A device that completes a buffer which was not the next one made
    /// available has not delivered a chain this driver can reconstruct.
    /// Stitching it together anyway would splice an unrelated frame into
    /// the middle of this one.
    #[test]
    fn an_out_of_order_chain_tail_is_refused() {
        let harness = NetHarness::new(RECEIVE_OFFLOAD_FEATURES);
        let head = vec![0x33_u8; 4000];
        let tail = vec![0x44_u8; 1000];

        harness.complete_rx(
            0,
            DeviceRxBuffer {
                header: Some(RxDeviceHeader {
                    num_buffers: 2,
                    ..RxDeviceHeader::default()
                }),
                payload: &head,
            },
        );
        // The buffer posted third, not the one that follows the head.
        harness.complete_rx(
            2,
            DeviceRxBuffer {
                header: None,
                payload: &tail,
            },
        );

        expect_device_fault(harness.receive());
    }

    /// A chain the driver refuses puts its reassembly buffer back.
    ///
    /// The pool is refilled by nothing but the drop of the frame owner
    /// built around a buffer, and a refused chain builds no frame, so a
    /// buffer taken on a path that ends in an error is gone for the
    /// life of the device. Once the last one is gone the queue pair
    /// stops for good: `receive_next_frame` reports an empty pool
    /// before it looks at the ring, so it delivers nothing at all — not
    /// even the single-buffer segments that need no reassembly buffer —
    /// and the used entries it leaves behind raise no further
    /// interrupt.
    #[test]
    fn a_refused_chain_returns_its_reassembly_buffer() {
        let harness = NetHarness::new(RECEIVE_OFFLOAD_FEATURES);
        let pool_len = harness.reassembly_pool().buffers.len();
        assert!(
            pool_len + 2 <= harness.device.queue_pairs[0].rx_slots.len(),
            "the test needs one receive slot per refusal plus a well-formed chain"
        );
        let head = vec![0x61_u8; 4000];
        let tail = vec![0x62_u8; 1000];

        // One refusal per pool buffer: a head that claims a tail the
        // device never completed. Each refusal takes a buffer out of
        // the pool on its way to the error.
        for index in 0..pool_len {
            harness.complete_rx(
                u16::try_from(index).expect("test token fits"),
                DeviceRxBuffer {
                    header: Some(RxDeviceHeader {
                        num_buffers: 2,
                        ..RxDeviceHeader::default()
                    }),
                    payload: &head,
                },
            );
            expect_device_fault(harness.receive());
            assert_eq!(
                harness.free_reassembly_buffers(),
                pool_len,
                "a refused chain must put its reassembly buffer back"
            );
        }

        // What the pool is for: the pair keeps assembling chains after
        // refusing one.
        let frame = harness
            .deliver_chain(
                u16::try_from(pool_len).expect("test token fits"),
                RxDeviceHeader::default(),
                &[&head, &tail],
            )
            .expect("a well-formed chain is accepted")
            .expect("a refused chain must not stop the queue pair");
        assert_eq!(frame.bytes.len(), head.len() + tail.len());
    }

    /// A drain that runs the pool dry stops instead of dropping frames,
    /// and picks the same chain up once the frames it handed over come
    /// back — the pool's byte capacity is the ring's, so an exhausted
    /// pool always means the stack is still holding what it was given.
    #[test]
    fn the_reassembly_pool_refills_across_drains() {
        let harness = NetHarness::new(RECEIVE_OFFLOAD_FEATURES);
        let pool_len = harness.reassembly_pool().buffers.len();
        assert!(
            (pool_len + 1) * 2 <= harness.device.queue_pairs[0].rx_slots.len(),
            "the test needs two receive slots per chain, one chain more than the pool holds"
        );
        let head = vec![0x51_u8; 4000];
        let tail = vec![0x52_u8; 1000];

        let held: Vec<RxFrame> = (0..pool_len)
            .map(|index| {
                harness.complete_chain(
                    u16::try_from(index * 2).expect("test token fits"),
                    RxDeviceHeader::default(),
                    &[&head, &tail],
                );
                harness
                    .receive()
                    .expect("a well-formed chain is accepted")
                    .expect("the driver should deliver the assembled frame")
            })
            .collect();
        assert_eq!(
            harness.free_reassembly_buffers(),
            0,
            "the frames handed to the stack hold every reassembly buffer"
        );

        harness.complete_chain(
            u16::try_from(pool_len * 2).expect("test token fits"),
            RxDeviceHeader::default(),
            &[&head, &tail],
        );
        assert!(
            harness
                .receive()
                .expect("an exhausted pool is not a device fault")
                .is_none(),
            "a drain with no free reassembly buffer stops rather than dropping the chain"
        );

        drop(held);
        assert_eq!(harness.free_reassembly_buffers(), pool_len);
        let frame = harness
            .receive()
            .expect("a well-formed chain is accepted")
            .expect("the chain the exhausted drain left in the ring is delivered next");
        assert_eq!(frame.bytes.len(), head.len() + tail.len());
    }

    /// A chain refused on its head's offload metadata takes its tail
    /// buffers with it, so the next drain starts at a real head.
    ///
    /// The head is where `num_buffers` lives, so a refusal that reposts
    /// it alone leaves the tails in the used ring for the next drain to
    /// parse as heads — frame payload read as a virtio-net header,
    /// which is either another fault or a chain assembled out of
    /// unrelated buffers.
    #[test]
    fn a_chain_refused_for_its_offload_gives_its_tail_back() {
        let harness = NetHarness::new(RECEIVE_OFFLOAD_FEATURES);
        let refused_head = vec![0x71_u8; 4000];
        let refused_tail = vec![0x72_u8; 1000];

        // virtio 1.2 §5.1.6.1: a frame is either partially checksummed
        // or validated, never both. The driver refuses this one on the
        // header alone, before a byte of it is copied — and by then it
        // knows the chain is two buffers long.
        harness.complete_chain(
            0,
            RxDeviceHeader {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM | VIRTIO_NET_HDR_F_DATA_VALID,
                ..RxDeviceHeader::default()
            },
            &[&refused_head, &refused_tail],
        );
        expect_device_fault(harness.receive());

        let head = vec![0x73_u8; 4000];
        let tail = vec![0x74_u8; 1000];
        harness.complete_chain(2, RxDeviceHeader::default(), &[&head, &tail]);
        let frame = harness
            .receive()
            .expect("the refused chain left a real head at the front of the used ring")
            .expect("the well-formed chain behind a refused one is delivered by the next drain");
        assert_eq!(frame.bytes.len(), head.len() + tail.len());
        assert_eq!(&frame.bytes[..head.len()], &head[..]);
        assert_eq!(&frame.bytes[head.len()..], &tail[..]);
    }

    /// The same for a chain refused midway, on a tail the device posted
    /// out of order: the tails behind the offending buffer go back with
    /// it.
    #[test]
    fn a_chain_refused_on_a_misplaced_tail_gives_the_rest_back() {
        let harness = NetHarness::new(RECEIVE_OFFLOAD_FEATURES);
        assert!(
            harness.device.queue_pairs[0].rx_slots.len() >= 6,
            "the test needs a three-buffer chain with a gap in it, then a pair more"
        );
        let refused_head = vec![0x81_u8; 4000];
        let refused_tail = vec![0x82_u8; 1000];

        // A head claiming three buffers, followed by two tails the
        // device completed out of the buffers *after* the one the head
        // named: the first tail's available-ring position is two past
        // the head's rather than one, which is a chain this driver
        // cannot reconstruct.
        harness.complete_rx(
            0,
            DeviceRxBuffer {
                header: Some(RxDeviceHeader {
                    num_buffers: 3,
                    ..RxDeviceHeader::default()
                }),
                payload: &refused_head,
            },
        );
        for token in [2, 3] {
            harness.complete_rx(
                token,
                DeviceRxBuffer {
                    header: None,
                    payload: &refused_tail,
                },
            );
        }
        expect_device_fault(harness.receive());

        let head = vec![0x83_u8; 4000];
        let tail = vec![0x84_u8; 1000];
        harness.complete_chain(4, RxDeviceHeader::default(), &[&head, &tail]);
        let frame = harness
            .receive()
            .expect("the refused chain left a real head at the front of the used ring")
            .expect("the well-formed chain behind a refused one is delivered by the next drain");
        assert_eq!(frame.bytes.len(), head.len() + tail.len());
        assert_eq!(&frame.bytes[..head.len()], &head[..]);
        assert_eq!(&frame.bytes[head.len()..], &tail[..]);
    }

    /// Builds a harness with `features`, negotiating `VIRTIO_NET_F_MTU`
    /// at 1500 bytes when `negotiate_mtu` is set.
    fn mtu_harness(features: u64, negotiate_mtu: bool) -> NetHarness {
        if negotiate_mtu {
            NetHarness::with_config(features | NET_FEATURE_MTU, |transport| {
                transport.set_config_u16(NET_CONFIG_MTU_OFFSET, 1500);
            })
        } else {
            NetHarness::new(features)
        }
    }

    /// A head whose payload alone exceeds the frame limit returns its
    /// whole chain instead of indexing past the reassembly buffer: it
    /// faults the device when `VIRTIO_NET_F_MTU` promised the limit,
    /// and is dropped and counted as a length error when it did not.
    #[test]
    fn an_oversized_head_is_refused_and_its_chain_returned() {
        for negotiate_mtu in [true, false] {
            let harness = mtu_harness(NET_FEATURE_MRG_RXBUF, negotiate_mtu);
            let limit = harness.device.max_receive_frame_len();
            // One mergeable page is 4096 bytes, so a head can carry more
            // than the frame limit without exceeding its slot.
            let oversized_head = vec![0x91_u8; limit + 1];
            assert!(oversized_head.len() + harness.device.header_len <= RX_PAGE_BYTES);
            let tail = vec![0x92_u8; 100];

            let result =
                harness.deliver_chain(0, RxDeviceHeader::default(), &[&oversized_head, &tail]);
            if negotiate_mtu {
                expect_device_fault(result);
                assert_eq!(harness.device.rx_length_errors(0), 0);
            } else {
                assert!(
                    result
                        .expect("an unnegotiated MTU limit does not fault the device")
                        .is_none(),
                    "an oversized frame above the fallback limit must be dropped"
                );
                assert_eq!(harness.device.rx_length_errors(0), 1);
            }

            let head = vec![0x93_u8; 1000];
            harness.complete_chain(2, RxDeviceHeader::default(), &[&head, &tail]);
            let frame = harness
                .receive()
                .expect("the rejected chain left a real head at the front of the used ring")
                .expect("the well-formed chain behind it is delivered");
            assert_eq!(frame.bytes.len(), head.len() + tail.len());
        }
    }

    /// One-buffer frames enforce `max_receive_frame_len` with the same
    /// rule as chains, whether or not `VIRTIO_NET_F_MRG_RXBUF` is
    /// negotiated: a frame at the limit is delivered, while a frame one
    /// byte over the limit faults the device when `VIRTIO_NET_F_MTU`
    /// promised it and is dropped and counted as a length error when
    /// the limit came from `DEFAULT_IP_MTU`.
    #[test]
    fn a_one_buffer_frame_one_byte_over_the_limit_obeys_the_mtu_contract() {
        for features in [0, NET_FEATURE_MRG_RXBUF] {
            for negotiate_mtu in [true, false] {
                let harness = mtu_harness(features, negotiate_mtu);
                let limit = harness.device.max_receive_frame_len();
                assert!(
                    limit + 1 + harness.device.header_len <= harness.device.rx_buffer_len,
                    "a frame one byte over the limit still fits its receive slot"
                );

                // A frame right at the limit is accepted on both paths.
                let exact = vec![0xa1_u8; limit];
                let delivered = harness
                    .deliver_chain(0, RxDeviceHeader::default(), &[&exact])
                    .expect("a frame at the limit is accepted")
                    .expect("a frame at the limit is delivered");
                assert_eq!(delivered.bytes.len(), limit);
                assert_eq!(harness.device.rx_length_errors(0), 0);
                drop(delivered);

                // One byte over the limit is rejected identically to a
                // chain: faulted when promised, dropped and counted
                // when assumed.
                let oversized = vec![0xa2_u8; limit + 1];
                let result = harness.deliver_chain(1, RxDeviceHeader::default(), &[&oversized]);
                if negotiate_mtu {
                    expect_device_fault(result);
                    assert_eq!(harness.device.rx_length_errors(0), 0);
                } else {
                    assert!(
                        result
                            .expect("an unnegotiated MTU limit does not fault the device")
                            .is_none(),
                        "an oversized one-buffer frame must be dropped"
                    );
                    assert_eq!(harness.device.rx_length_errors(0), 1);
                }

                // The slot was returned to the device and the next
                // frame arrives cleanly.
                let follow_up = vec![0xa3_u8; 64];
                let next = harness
                    .deliver_chain(2, RxDeviceHeader::default(), &[&follow_up])
                    .expect("a valid frame behind an oversized one is accepted")
                    .expect("the valid frame is delivered");
                assert_eq!(next.bytes.as_ref(), follow_up.as_slice());
                drop(next);
                harness.receive().expect("an empty ring is not an error");

                let state = harness.device.queue_pairs[0]
                    .rx_state
                    .try_lock()
                    .expect("test receive state is uncontended");
                assert_eq!(
                    state.rx_queue.available_descriptors(),
                    0,
                    "every receive slot must be back in the device's hands"
                );
            }
        }
    }

    /// A two-buffer mergeable frame whose head fits and whose tail
    /// pushes the assembled length one byte past `max_receive_frame_len`
    /// obeys the same MTU rule as a one-buffer frame, returns both
    /// receive slots and its reassembly buffer, and leaves the ring
    /// aligned on the next frame.
    #[test]
    fn a_two_buffer_frame_one_byte_over_the_limit_obeys_the_mtu_contract() {
        for negotiate_mtu in [true, false] {
            let harness = mtu_harness(NET_FEATURE_MRG_RXBUF, negotiate_mtu);
            let limit = harness.device.max_receive_frame_len();
            let pool_len = harness.reassembly_pool().buffers.len();

            // Exact limit across two buffers is accepted and assembled.
            let head = vec![0xb1_u8; 1000];
            let exact_tail = vec![0xb2_u8; limit - head.len()];
            let delivered = harness
                .deliver_chain(0, RxDeviceHeader::default(), &[&head, &exact_tail])
                .expect("a two-buffer frame at the limit is accepted")
                .expect("the two-buffer frame is delivered");
            assert_eq!(delivered.bytes.len(), limit);
            assert_eq!(harness.device.rx_length_errors(0), 0);
            drop(delivered);
            assert_eq!(harness.free_reassembly_buffers(), pool_len);

            // One byte past the limit on the tail buffer.
            let oversized_tail = vec![0xb3_u8; limit - head.len() + 1];
            let result =
                harness.deliver_chain(2, RxDeviceHeader::default(), &[&head, &oversized_tail]);
            if negotiate_mtu {
                expect_device_fault(result);
                assert_eq!(harness.device.rx_length_errors(0), 0);
            } else {
                assert!(
                    result
                        .expect("an unnegotiated MTU limit does not fault the device")
                        .is_none(),
                    "an oversized two-buffer frame must be dropped"
                );
                assert_eq!(harness.device.rx_length_errors(0), 1);
            }
            assert_eq!(
                harness.free_reassembly_buffers(),
                pool_len,
                "dropping or refusing an oversized chain must return its reassembly buffer"
            );

            // A valid chain behind it arrives cleanly and no receive
            // slots were leaked.
            let follow_head = vec![0xb4_u8; 800];
            let follow_tail = vec![0xb5_u8; 400];
            let next = harness
                .deliver_chain(4, RxDeviceHeader::default(), &[&follow_head, &follow_tail])
                .expect("a valid chain behind an oversized one is accepted")
                .expect("the valid chain is delivered");
            assert_eq!(next.bytes.len(), follow_head.len() + follow_tail.len());
            assert_eq!(&next.bytes[..follow_head.len()], follow_head.as_slice());
            assert_eq!(&next.bytes[follow_head.len()..], follow_tail.as_slice());
            drop(next);
            harness.receive().expect("an empty ring is not an error");

            let state = harness.device.queue_pairs[0]
                .rx_state
                .try_lock()
                .expect("test receive state is uncontended");
            assert_eq!(
                state.rx_queue.available_descriptors(),
                0,
                "every receive slot must be back in the device's hands"
            );
        }
    }

    /// Dropping a frame above an unnegotiated MTU inside a multi-frame
    /// drain does not abort the drain: frames behind it are delivered
    /// in the same pass while the dropped frame still counts against
    /// the drain budget.
    #[test]
    fn an_unnegotiated_oversized_frame_does_not_abort_a_batch_drain() {
        let harness = mtu_harness(NET_FEATURE_MRG_RXBUF, false);
        let limit = harness.device.max_receive_frame_len();
        let oversized = vec![0xc1_u8; limit + 1];
        let good = vec![0xc2_u8; 128];

        harness.complete_chain(0, RxDeviceHeader::default(), &[&oversized]);
        harness.complete_chain(1, RxDeviceHeader::default(), &[&good]);

        let mut delivered = Vec::new();
        let drain = harness
            .device
            .try_receive_frames_immediate_on_pair(0, 8, |frame| {
                delivered.push(frame.bytes.to_vec());
            })
            .expect("the receive ring is uncontended");
        assert_eq!(drain.received, 1);
        assert!(drain.refusal.is_none());
        assert_eq!(harness.device.rx_length_errors(0), 1);
        assert_eq!(delivered, [good]);
    }

    /// Protocol violations — contradictory offload flags or a truncated
    /// mergeable chain — still fault the device even when the frame is
    /// also longer than an unnegotiated fallback MTU.
    #[test]
    fn protocol_violations_still_fault_without_negotiated_mtu() {
        let harness = mtu_harness(NET_FEATURE_MRG_RXBUF | NET_FEATURE_GUEST_CSUM, false);
        let limit = harness.device.max_receive_frame_len();
        let oversized = vec![0xd1_u8; limit + 1];

        expect_device_fault(harness.deliver_chain(
            0,
            RxDeviceHeader {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM | VIRTIO_NET_HDR_F_DATA_VALID,
                ..RxDeviceHeader::default()
            },
            &[&oversized],
        ));
        assert_eq!(harness.device.rx_length_errors(0), 0);

        // Head claims two buffers, exceeds the unnegotiated limit, and
        // the device never published the tail buffer.
        harness.complete_rx(
            1,
            DeviceRxBuffer {
                header: Some(RxDeviceHeader {
                    num_buffers: 2,
                    ..RxDeviceHeader::default()
                }),
                payload: &oversized,
            },
        );
        expect_device_fault(harness.receive());
        assert_eq!(harness.device.rx_length_errors(0), 0);
    }

    /// The per-frame checksum report is what the stack decides trust
    /// from, so each header flag has to arrive intact.
    #[test]
    fn the_per_frame_checksum_report_reaches_the_stack() {
        let harness = NetHarness::new(RECEIVE_OFFLOAD_FEATURES);
        let payload = vec![0x5a_u8; 64];

        let validated = harness
            .deliver_chain(
                0,
                RxDeviceHeader {
                    flags: VIRTIO_NET_HDR_F_DATA_VALID,
                    ..RxDeviceHeader::default()
                },
                &[&payload],
            )
            .expect("a validated frame is accepted")
            .expect("the driver should deliver the frame");
        assert_eq!(validated.offload.checksum, RxChecksumReport::Validated);
        assert_eq!(validated.offload.large_receive_segment_bytes, None);
        drop(validated);

        let partial = harness
            .deliver_chain(
                1,
                RxDeviceHeader {
                    flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                    csum_start: 34,
                    csum_offset: 16,
                    ..RxDeviceHeader::default()
                },
                &[&payload],
            )
            .expect("a partially checksummed frame is accepted")
            .expect("the driver should deliver the frame");
        assert_eq!(
            partial.offload.checksum,
            RxChecksumReport::Partial {
                start: 34,
                offset: 16,
            }
        );
        drop(partial);

        let plain = harness
            .deliver_chain(2, RxDeviceHeader::default(), &[&payload])
            .expect("a frame without offload metadata is accepted")
            .expect("the driver should deliver the frame");
        assert_eq!(plain.offload.checksum, RxChecksumReport::Unverified);
    }

    /// virtio 1.2 §5.1.6.1 allows one of the two checksum flags, never
    /// both, and neither at all without VIRTIO_NET_F_GUEST_CSUM.
    #[test]
    fn contradictory_checksum_flags_are_refused() {
        let harness = NetHarness::new(RECEIVE_OFFLOAD_FEATURES);
        let payload = vec![0x5a_u8; 64];

        expect_device_fault(harness.deliver_chain(
            0,
            RxDeviceHeader {
                flags: VIRTIO_NET_HDR_F_DATA_VALID | VIRTIO_NET_HDR_F_NEEDS_CSUM,
                ..RxDeviceHeader::default()
            },
            &[&payload],
        ));

        let without_offload = NetHarness::new(0);
        expect_device_fault(without_offload.deliver_chain(
            0,
            RxDeviceHeader {
                flags: VIRTIO_NET_HDR_F_DATA_VALID,
                ..RxDeviceHeader::default()
            },
            &[&payload],
        ));
    }

    /// A coalesced frame reports the wire segment size it was built from,
    /// and a segmentation type the driver never negotiated is refused.
    #[test]
    fn a_coalesced_frame_reports_its_segment_size() {
        let harness = NetHarness::new(RECEIVE_OFFLOAD_FEATURES);
        let payload = vec![0x77_u8; 6000];

        let frame = harness
            .deliver_chain(
                0,
                RxDeviceHeader {
                    flags: VIRTIO_NET_HDR_F_DATA_VALID,
                    gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
                    gso_size: 1448,
                    ..RxDeviceHeader::default()
                },
                &[&payload[..4000], &payload[4000..]],
            )
            .expect("a coalesced frame is accepted")
            .expect("the driver should deliver the frame");
        assert_eq!(frame.offload.large_receive_segment_bytes, Some(1448));
        assert_eq!(frame.bytes.len(), payload.len());

        let without_segmentation = NetHarness::new(NET_FEATURE_GUEST_CSUM | NET_FEATURE_MRG_RXBUF);
        expect_device_fault(without_segmentation.deliver_chain(
            0,
            RxDeviceHeader {
                gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
                gso_size: 1448,
                ..RxDeviceHeader::default()
            },
            &[&payload[..1000]],
        ));
    }

    /// A configuration-change interrupt is what tells the driver to
    /// re-read the link status; a used-buffer interrupt is not.
    #[test]
    fn a_configuration_change_republishes_the_link_state() {
        let harness = NetHarness::with_config(NET_FEATURE_STATUS, |transport| {
            transport.set_config_u16(NET_CONFIG_STATUS_OFFSET, NET_STATUS_LINK_UP);
        });
        assert_eq!(harness.device.link_state(), LinkState::Up);

        // The link drops, but only a queue interrupt is raised: nothing
        // told the driver its configuration moved.
        harness
            .device
            .transport
            .set_config_u16(NET_CONFIG_STATUS_OFFSET, 0);
        harness.device.transport.raise_interrupt(1);
        harness.device.handle_interrupt();
        assert_eq!(harness.device.link_state(), LinkState::Up);

        harness.device.transport.raise_interrupt(2);
        harness.device.handle_interrupt();
        assert_eq!(harness.device.link_state(), LinkState::Down);

        harness
            .device
            .transport
            .set_config_u16(NET_CONFIG_STATUS_OFFSET, NET_STATUS_LINK_UP);
        harness.device.transport.raise_interrupt(3);
        harness.device.handle_interrupt();
        assert_eq!(harness.device.link_state(), LinkState::Up);
        assert_eq!(harness.device.transport.acknowledged_interrupts(), 3);
    }

    /// A device without VIRTIO_NET_F_STATUS keeps no link status, and
    /// the zeroed configuration space must not read as a dead link.
    #[test]
    fn a_device_without_status_is_always_up() {
        let harness = NetHarness::new(0);

        assert_eq!(harness.device.link_state(), LinkState::Up);
        harness.device.transport.raise_interrupt(2);
        harness.device.handle_interrupt();
        assert_eq!(harness.device.link_state(), LinkState::Up);
    }

    /// A per-queue interrupt is that pair's progress alone. The
    /// transport has already delivered it to the pair's own processor,
    /// and every pair has a packet pump parked on its channel, so the
    /// waiters this interrupt can serve are exactly the ones parked on
    /// the pair — a waiter anywhere else learns of the frame through
    /// the arrival signal the pump raises for its shard. Raising the
    /// interface-wide channel here would wake every parked socket on
    /// every pair to look at work none of them owns.
    #[test]
    fn a_per_queue_interrupt_reports_progress_on_its_own_channel() {
        let harness = NetHarness::new(0);
        let mark = harness.device.interrupt_mark(0);

        harness.device.handle_interrupt_on(0);

        assert_eq!(
            harness.device.queue_pairs[0].interrupts.generation(),
            mark.queue + 1,
            "the pair's own waiters must hear its interrupt"
        );
        assert_eq!(
            mark.device,
            Some(harness.device.interrupts.generation()),
            "the device-wide channel is for events that belong to no pair"
        );
    }

    /// On the single-interrupt path, a queue pair whose receive or
    /// transmit lock is held when the interrupt lands cannot be proven
    /// idle — a completion may have arrived right after the holder's
    /// last empty pop — so the handler must still record the pair and
    /// raise its wake rather than dropping it.
    #[test]
    fn a_contended_pair_still_gets_its_wake_on_the_single_interrupt_path() {
        let harness = NetHarness::new(0);

        // Hold `rx_state` to simulate another processor draining the ring.
        let mark = harness.device.interrupt_mark(0);
        let rx_guard = harness.device.queue_pairs[0]
            .rx_state
            .try_lock()
            .expect("rx_state should be unlocked");
        let progress = harness.device.handle_interrupt();
        drop(rx_guard);
        assert_eq!(progress.iter().collect::<alloc::vec::Vec<_>>(), [0]);
        assert_eq!(
            harness.device.queue_pairs[0].interrupts.generation(),
            mark.queue + 1,
            "a contended rx_state must still wake its queue pair"
        );
        assert_eq!(harness.device.queue_interrupts(0), 1);

        // Hold `tx_state` to simulate another processor submitting/draining TX.
        let mark = harness.device.interrupt_mark(0);
        let tx_guard = harness.device.queue_pairs[0]
            .tx_state
            .try_lock()
            .expect("tx_state should be unlocked");
        let progress = harness.device.handle_interrupt();
        drop(tx_guard);
        assert_eq!(progress.iter().collect::<alloc::vec::Vec<_>>(), [0]);
        assert_eq!(
            harness.device.queue_pairs[0].interrupts.generation(),
            mark.queue + 1,
            "a contended tx_state must still wake its queue pair"
        );
        assert_eq!(harness.device.queue_interrupts(0), 2);
    }

    #[test]
    fn descriptor_bitset_tracks_sparse_tokens() {
        let mut bits = DescriptorBitSet::new(130);

        bits.set(0);
        bits.set(65);
        bits.set(129);

        assert!(bits.get(0));
        assert!(bits.get(65));
        assert!(bits.get(129));
        assert!(!bits.get(64));

        bits.clear(65);
        assert!(bits.get(0));
        assert!(!bits.get(65));
        assert!(bits.get(129));
    }

    /// A transmit payload the way a consumer makes one: allocated from the
    /// device, filled, and frozen into the refcounted handle the stack
    /// queues.
    fn transmit_payload<T: crate::transport::VirtioTransport>(
        device: &VirtioNetDevice<T>,
        bytes: usize,
        fill: u8,
    ) -> Bytes {
        let mut buffer = device
            .transmit_payload(bytes)
            .expect("the device allocates a payload buffer");
        buffer.as_mut().fill(fill);
        Bytes::from_owner(buffer)
    }

    /// A scatter frame reaches the device as two descriptors: the
    /// header prefix out of the driver's own slot, and the payload
    /// pointed at where the caller already had it. The driver keeps the
    /// payload alive for exactly as long as the device owns the
    /// descriptor, so the caller may drop its handle immediately.
    #[test]
    fn a_scatter_frame_chains_its_payload_by_reference_until_completion() {
        let harness = NetHarness::new(NET_FEATURE_CSUM);
        let headers = [0x11_u8; 54];
        let payload = transmit_payload(&harness.device, 2048, 0xa5);
        let payload_address = payload.as_ptr() as u64;
        let token = {
            let state = harness.device.queue_pairs[0]
                .tx_state
                .try_lock()
                .expect("test transmit state is uncontended");
            state.tx_queue.next_free_descriptor()
        };

        let submitted = harness
            .device
            .try_transmit_scatter_immediate_on_pair(
                0,
                &[helios_netstack::TxFrameRef {
                    bytes: &headers,
                    payload: Some(&payload),
                    checksum: None,
                    segmentation: None,
                }],
            )
            .expect("scatter submission should succeed")
            .expect("the transmit ring is uncontended in tests");
        assert_eq!(submitted, 1);
        // The caller's handle is gone; only the driver's pin keeps the
        // payload alive while the device reads it.
        drop(payload);

        let chain = {
            let state = harness.device.queue_pairs[0]
                .tx_state
                .try_lock()
                .expect("test transmit state is uncontended");
            let pinned = state.tx_payloads[usize::from(token)]
                .as_ref()
                .expect("the driver pins a scatter payload until completion");
            assert_eq!(pinned.as_ptr() as u64, payload_address);
            assert_eq!(pinned.len(), 2048);
            state.tx_queue.device_chain(token)
        };
        assert_eq!(chain.len(), 2, "prefix descriptor plus payload descriptor");
        assert_eq!(
            chain[0].1 as usize,
            harness.device.header_len + headers.len(),
            "the prefix descriptor covers the virtio header and the frame headers"
        );
        assert_eq!(
            chain[1],
            (payload_address, 2048, false),
            "the payload descriptor points at the caller's bytes, read-only"
        );

        harness.device.queue_pairs[0]
            .tx_state
            .try_lock()
            .expect("test transmit state is uncontended")
            .tx_queue
            .device_complete(token, 0);
        let reclaimed = harness
            .device
            .reclaim_transmit_completions_immediate_on_pair(0, 8)
            .expect("completion drain should succeed")
            .expect("the transmit ring is uncontended in tests");
        assert_eq!(reclaimed, 1);
        let state = harness.device.queue_pairs[0]
            .tx_state
            .try_lock()
            .expect("test transmit state is uncontended");
        assert!(
            state.tx_payloads[usize::from(token)].is_none(),
            "a completed descriptor releases the payload it was reading"
        );
    }

    /// The used ring is not the available ring: a device may finish
    /// the second chain first, and the driver must release that chain's
    /// payload and only that one.
    #[test]
    fn an_out_of_order_completion_releases_only_its_own_payload() {
        let harness = NetHarness::new(NET_FEATURE_CSUM);
        let headers = [0x22_u8; 54];
        let first = transmit_payload(&harness.device, 512, 0x11);
        let second = transmit_payload(&harness.device, 768, 0x22);
        let first_address = first.as_ptr() as u64;
        let second_address = second.as_ptr() as u64;
        let first_token = {
            let state = harness.device.queue_pairs[0]
                .tx_state
                .try_lock()
                .expect("test transmit state is uncontended");
            state.tx_queue.next_free_descriptor()
        };

        let submitted = harness
            .device
            .try_transmit_scatter_immediate_on_pair(
                0,
                &[
                    helios_netstack::TxFrameRef {
                        bytes: &headers,
                        payload: Some(&first),
                        checksum: None,
                        segmentation: None,
                    },
                    helios_netstack::TxFrameRef {
                        bytes: &headers,
                        payload: Some(&second),
                        checksum: None,
                        segmentation: None,
                    },
                ],
            )
            .expect("scatter submission should succeed")
            .expect("the transmit ring is uncontended in tests");
        assert_eq!(submitted, 2);
        drop(first);
        drop(second);

        let second_token = {
            let state = harness.device.queue_pairs[0]
                .tx_state
                .try_lock()
                .expect("test transmit state is uncontended");
            let second_token = state
                .tx_payloads
                .iter()
                .position(|pinned| {
                    pinned
                        .as_ref()
                        .is_some_and(|payload| payload.as_ptr() as u64 == second_address)
                })
                .expect("the second frame's payload is pinned");
            u16::try_from(second_token).expect("test token fits")
        };
        assert_ne!(second_token, first_token);

        // The device finishes the second chain first.
        harness.device.queue_pairs[0]
            .tx_state
            .try_lock()
            .expect("test transmit state is uncontended")
            .tx_queue
            .device_complete(second_token, 0);
        let reclaimed = harness
            .device
            .reclaim_transmit_completions_immediate_on_pair(0, 8)
            .expect("completion drain should succeed")
            .expect("the transmit ring is uncontended in tests");
        assert_eq!(reclaimed, 1);

        let state = harness.device.queue_pairs[0]
            .tx_state
            .try_lock()
            .expect("test transmit state is uncontended");
        assert!(
            state.tx_payloads[usize::from(second_token)].is_none(),
            "the completed chain released its payload"
        );
        let still_pinned = state.tx_payloads[usize::from(first_token)]
            .as_ref()
            .expect("the chain the device still owns keeps its payload");
        assert_eq!(still_pinned.as_ptr() as u64, first_address);
        assert_eq!(still_pinned.len(), 512);
    }

    /// virtio 1.2 §5.1.6.2: an oversized frame carries NEEDS_CSUM with
    /// its csum_start/csum_offset, the segmentation family in
    /// `gso_type`, the replicated header length in `hdr_len`, and the
    /// per-segment payload in `gso_size`. Every byte of that header is
    /// pinned here, for both address families and with and without the
    /// ECN modifier.
    #[test]
    fn tx_payload_write_populates_gso_header() {
        let header_len = size_of::<VirtioNetHeader>();
        let mut buffer = [0u8; 256];
        let frame = [0u8; 60];
        let checksum = Some(TxChecksumMeta {
            start: 34,
            offset: 16,
        });
        write_tx_payload(
            &mut buffer,
            header_len,
            &frame,
            checksum,
            Some(TxGsoMeta {
                ipv6: false,
                hdr_len: 54,
                mss: 1460,
                ecn: false,
            }),
        )
        .expect("gso payload fits");
        assert_eq!(buffer[0], super::VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert_eq!(buffer[1], super::VIRTIO_NET_HDR_GSO_TCPV4);
        assert_eq!(&buffer[2..4], &54u16.to_le_bytes());
        assert_eq!(&buffer[4..6], &1460u16.to_le_bytes());
        assert_eq!(&buffer[6..8], &34u16.to_le_bytes());
        assert_eq!(&buffer[8..10], &16u16.to_le_bytes());

        // IPv6 selects the TCPV6 family, and CWR in the header template
        // rides along as the ECN modifier on it.
        write_tx_payload(
            &mut buffer,
            header_len,
            &frame,
            checksum,
            Some(TxGsoMeta {
                ipv6: true,
                hdr_len: 74,
                mss: 1440,
                ecn: true,
            }),
        )
        .expect("ipv6 gso payload fits");
        assert_eq!(
            buffer[1],
            super::VIRTIO_NET_HDR_GSO_TCPV6 | super::VIRTIO_NET_HDR_GSO_ECN
        );
        assert_eq!(&buffer[2..4], &74u16.to_le_bytes());
        assert_eq!(&buffer[4..6], &1440u16.to_le_bytes());

        // A non-GSO frame reusing the slot scrubs gso_type back to NONE.
        write_tx_payload(&mut buffer, header_len, &frame, None, None).expect("plain payload fits");
        assert_eq!(buffer[1], super::VIRTIO_NET_HDR_GSO_NONE);
        assert_eq!(&buffer[2..6], &[0u8; 4]);
    }

    #[test]
    fn tx_payload_write_rewrites_net_header_per_frame() {
        let zero_header = [0; size_of::<VirtioNetHeader>()];
        let header_len = zero_header.len();
        let mut buffer = [0u8; 64];
        let first = [1u8; 8];
        let second = [2u8; 4];

        assert_eq!(
            write_tx_payload(
                &mut buffer,
                header_len,
                &first,
                Some(TxChecksumMeta {
                    start: 34,
                    offset: 16,
                }),
                None,
            )
            .expect("first payload fits"),
            header_len + first.len()
        );
        assert_eq!(buffer[0], super::VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert_eq!(&buffer[6..8], &34u16.to_le_bytes());
        assert_eq!(&buffer[8..10], &16u16.to_le_bytes());
        assert_eq!(&buffer[header_len..header_len + first.len()], first);

        // A non-offload frame reusing the slot must scrub the stale
        // NEEDS_CSUM header back to all-zero.
        assert_eq!(
            write_tx_payload(&mut buffer, header_len, &second, None, None)
                .expect("second payload fits"),
            header_len + second.len()
        );
        assert_eq!(&buffer[..header_len], zero_header);
        assert_eq!(&buffer[header_len..header_len + second.len()], second);
    }

    /// virtio-net lays its queues out RX0, TX0, RX1, TX1, ... and the
    /// control queue follows every pair the *device* advertises, not
    /// every pair the driver activated. Programming a coalescing budget
    /// for the wrong index would silently tune somebody else's ring.
    #[test]
    fn queue_indices_follow_the_virtio_net_layout() {
        assert_eq!(super::rx_queue_index(0), 0);
        assert_eq!(super::tx_queue_index(0), 1);
        assert_eq!(super::rx_queue_index(3), 6);
        assert_eq!(super::tx_queue_index(3), 7);
        assert_eq!(super::control_queue_index(4), 8);
    }

    /// The table the device is handed has to be the same function the
    /// driver evaluates in software, entry for entry, or a steered
    /// frame lands on a queue whose processor does not own the socket.
    #[test]
    fn the_rss_table_matches_the_software_rule() {
        for pairs in [1usize, 2, 3, 4, 8] {
            for slot in 0..super::RSS_INDIRECTION_ENTRIES {
                let queue = super::rss_indirection_entry(slot, pairs);
                assert!(queue < pairs);
                assert_eq!(
                    queue,
                    super::FlowHash::new(slot as u32).bucket(pairs),
                    "the programmed table and the software bucket must agree"
                );
            }
        }
    }

    /// A device that cannot hold the driver's table or key, or that
    /// cannot hash all four flow types, is left unsteered rather than
    /// half-programmed.
    #[test]
    fn rss_limits_are_checked_before_the_device_is_steered() {
        let usable = super::RssLimits {
            max_key_bytes: super::RSS_KEY_BYTES,
            max_table_len: super::RSS_INDIRECTION_ENTRIES,
            supported_hash_types: super::NET_RSS_HASH_TYPES,
        };
        assert!(usable.accepts_our_table());
        assert!(
            !super::RssLimits {
                max_key_bytes: super::RSS_KEY_BYTES - 1,
                ..usable
            }
            .accepts_our_table()
        );
        assert!(
            !super::RssLimits {
                max_table_len: super::RSS_INDIRECTION_ENTRIES - 1,
                ..usable
            }
            .accepts_our_table()
        );
        assert!(
            !super::RssLimits {
                supported_hash_types: super::NET_RSS_HASH_TYPES & !super::NET_HASH_TYPE_UDPV6,
                ..usable
            }
            .accepts_our_table()
        );
        // A device offering more than the driver needs is still usable.
        assert!(
            super::RssLimits {
                max_key_bytes: 64,
                max_table_len: 512,
                supported_hash_types: u32::MAX,
            }
            .accepts_our_table()
        );
    }

    /// The progress mask an interrupt hands back is what a single-line
    /// transport steers by, so it has to name exactly the pairs with
    /// completions and nothing else.
    #[test]
    fn queue_pair_progress_names_only_the_pairs_recorded() {
        let mut progress = super::QueuePairProgress::none();
        assert!(progress.is_empty());
        assert_eq!(progress.iter().count(), 0);

        progress.record(0);
        progress.record(3);
        // Recording a pair twice is not two wakes.
        progress.record(3);
        assert!(!progress.is_empty());
        assert_eq!(progress.iter().collect::<alloc::vec::Vec<_>>(), [0, 3]);

        let mut full = super::QueuePairProgress::none();
        for pair_idx in 0..usize::from(super::NET_MAX_QUEUE_PAIRS) {
            full.record(pair_idx);
        }
        assert_eq!(full.iter().count(), usize::from(super::NET_MAX_QUEUE_PAIRS));
    }

    #[test]
    #[should_panic(expected = "outside the maximum this driver brings up")]
    fn a_pair_beyond_the_maximum_is_rejected() {
        let mut progress = super::QueuePairProgress::none();
        progress.record(usize::from(super::NET_MAX_QUEUE_PAIRS));
    }

    /// The hash the device reports is only meaningful when it says it
    /// classified the frame, and it only exists in the longer header.
    #[test]
    fn a_reported_hash_needs_both_the_long_header_and_a_report_type() {
        let mut header = [0_u8; super::HASH_REPORT_HEADER_BYTES];
        header[12..16].copy_from_slice(&0xdead_beef_u32.to_le_bytes());
        header[16..18].copy_from_slice(&1_u16.to_le_bytes());

        let long = super::RxHeader::parse(&header, super::HASH_REPORT_HEADER_BYTES);
        assert_eq!(
            long.flow_hash().map(super::FlowHash::get),
            Some(0xdead_beef)
        );

        // The same bytes read as a short header report nothing: those
        // eight bytes are the next frame's, not a hash.
        let short = super::RxHeader::parse(&header, size_of::<VirtioNetHeader>());
        assert_eq!(short.flow_hash(), None);

        // A long header whose report type is NONE means the device
        // classified nothing.
        header[16..18].copy_from_slice(&super::NET_HASH_REPORT_NONE.to_le_bytes());
        assert_eq!(
            super::RxHeader::parse(&header, super::HASH_REPORT_HEADER_BYTES).flow_hash(),
            None
        );
    }

    #[test]
    fn max_virtqueue_pairs_is_read_with_a_half_word_access() {
        use super::VirtioTransport as _;

        // A device that offers nothing past MQ ends its configuration
        // structure at byte 10, and answers a dword read at 8, which runs
        // two bytes past that end, with all-ones. The field is 16 bits
        // wide and has to be read as such.
        let transport = FakeTransport::new(FakeTransportConfig {
            device_type: DeviceType::Network,
            offered_features: VirtioFeatures::VERSION_1.bits()
                | NET_FEATURE_MQ
                | NET_FEATURE_CTRL_VQ,
            queue_size: 8,
            supports_queue_reset: false,
            absent_queues: &[],
        });
        transport.set_config_u16(NET_CONFIG_MAX_VIRTQUEUE_PAIRS_OFFSET, 4);
        transport.bound_config_len(NET_CONFIG_MTU_OFFSET);
        assert_eq!(
            transport.read_config_u32(NET_CONFIG_MAX_VIRTQUEUE_PAIRS_OFFSET),
            u32::MAX
        );
        assert_eq!(read_max_virtqueue_pairs(&transport), 4);
    }

    #[test]
    fn coalescing_budget_encodes_the_control_queue_payloads() {
        let budget = super::CoalescingBudget {
            max_packets: 8,
            max_usecs: 50,
        };

        // `struct virtio_net_ctrl_coal`: max_packets then max_usecs.
        assert_eq!(budget.encode(), [8, 0, 0, 0, 50, 0, 0, 0]);

        // `struct virtio_net_ctrl_coal_vq`: the virtqueue number, two
        // reserved bytes, then the same budget.
        assert_eq!(
            budget.encode_for_queue(super::tx_queue_index(2)),
            [5, 0, 0, 0, 8, 0, 0, 0, 50, 0, 0, 0]
        );
    }

    /// A device presenting `queue_size`-deep queues at every index
    /// except the ones named, advertising `advertised_pairs` in its
    /// configuration space.
    fn multiqueue_transport(
        offered_features: u64,
        advertised_pairs: u16,
        absent_queues: &'static [u16],
    ) -> FakeTransport {
        let transport = FakeTransport::new(FakeTransportConfig {
            device_type: DeviceType::Network,
            offered_features: VirtioFeatures::VERSION_1.bits() | offered_features,
            queue_size: 8,
            supports_queue_reset: false,
            absent_queues,
        });
        transport.set_config_u16(NET_CONFIG_MAX_VIRTQUEUE_PAIRS_OFFSET, advertised_pairs);
        transport
    }

    /// `max_virtqueue_pairs` is a ceiling the device advertises, not a
    /// promise. A driver that treats a missing pair as fatal turns a
    /// working single-pair NIC into a boot failure, which is what the
    /// x86 bench lane hit under a multi-queue tap (issue #91).
    #[test]
    fn a_device_advertising_more_pairs_than_it_presents_comes_up_on_the_pairs_it_has() {
        let transport = multiqueue_transport(
            NET_FEATURE_MQ | NET_FEATURE_CTRL_VQ,
            4,
            // Pair 1's receive queue is missing, so only pair 0 is
            // usable. The control queue still sits at 2 * 4.
            &[2],
        );

        let device = VirtioNetDevice::new(
            transport,
            QueuePairBudget::new(usize::from(super::NET_MAX_QUEUE_PAIRS)),
        )
        .expect("a device with one usable pair is a device the driver can drive");

        assert_eq!(device.queue_pair_count(), 1);
    }

    /// #381: a pair past the processor count is programmed on the
    /// device but drained by nobody — one packet pump runs per
    /// processor — so the pair budget the backend hands in caps the
    /// activated set, whatever the device advertised.
    ///
    /// The budget here is a single pair because the fake transport
    /// cannot answer the control-queue command that activates a
    /// second one; what the test pins is that four advertised pairs
    /// come up as exactly the budget, with the control queue still
    /// found at the index the *device's* count puts it at.
    #[test]
    fn a_device_advertising_more_pairs_than_the_budget_activates_the_budget() {
        let transport = multiqueue_transport(NET_FEATURE_MQ | NET_FEATURE_CTRL_VQ, 4, &[]);

        let device = VirtioNetDevice::new(transport, QueuePairBudget::new(1))
            .expect("a device with more pairs than the budget still comes up");

        assert_eq!(device.queue_pair_count(), 1);
        let programmed = device
            .transport
            .programmed_queues()
            .iter()
            .map(|queue| queue.index)
            .collect::<alloc::vec::Vec<_>>();
        // Pair 0's receive and transmit virtqueues, then the control
        // queue at `2 * advertised` — two pairs' worth of indices
        // nobody probed sit between them.
        assert_eq!(programmed, [0, 1, 8]);
    }

    /// The driver accepts `CTRL_VQ` before it can see whether the queue
    /// is there. Discovering it is not has to name the device's own
    /// disagreement, not surface later as a bare "operation is not
    /// supported" from the first command sent (issue #91).
    #[test]
    fn a_control_queue_the_device_does_not_present_is_named_at_bring_up() {
        // The driver only accepts `CTRL_VQ` when it has something to
        // say over it, so this is the multiqueue shape with the control
        // queue — at 2 * 4 — missing.
        let transport = multiqueue_transport(NET_FEATURE_MQ | NET_FEATURE_CTRL_VQ, 4, &[8]);

        let Err(error) = VirtioNetDevice::new(
            transport,
            QueuePairBudget::new(usize::from(super::NET_MAX_QUEUE_PAIRS)),
        ) else {
            panic!("a device that offers a queue it does not have is misconfigured");
        };

        assert!(
            matches!(error, IoError::InvalidDeviceConfig(detail) if detail.contains("control queue")),
            "the failure must name the control queue, got {error}"
        );
    }

    /// A frame with nothing but its headers, enough to put a chain on a
    /// transmit ring.
    fn send_one_frame(harness: &NetHarness) -> u16 {
        let token = harness.device.queue_pairs[0]
            .tx_state
            .try_lock()
            .expect("test transmit state is uncontended")
            .tx_queue
            .next_free_descriptor();
        let submitted = harness
            .device
            .try_transmit_scatter_immediate_on_pair(
                0,
                &[helios_netstack::TxFrameRef {
                    bytes: &[0x33_u8; 54],
                    payload: None,
                    checksum: None,
                    segmentation: None,
                }],
            )
            .expect("submission should succeed")
            .expect("the transmit ring is uncontended in tests");
        assert_eq!(submitted, 1);
        token
    }

    /// A batch whose second frame cannot be placed: the first is already
    /// on the ring, so it is published and reported as accepted rather
    /// than left in flight behind an error, and the frame that failed
    /// reports its own error on the next pass, where it heads the batch.
    #[test]
    fn a_batch_that_fails_partway_publishes_the_frames_already_placed() {
        let harness = NetHarness::new(0);
        let (token, oversized) = {
            let state = harness.device.queue_pairs[0]
                .tx_state
                .try_lock()
                .expect("test transmit state is uncontended");
            (
                state.tx_queue.next_free_descriptor(),
                alloc::vec![0x44_u8; state.tx_buffer_len],
            )
        };
        let good = [0x33_u8; 54];
        let frame = |bytes| helios_netstack::TxFrameRef {
            bytes,
            payload: None,
            checksum: None,
            segmentation: None,
        };

        let accepted = harness
            .device
            .try_transmit_scatter_immediate_on_pair(0, &[frame(&good), frame(&oversized)])
            .expect("the placed frame is reported, not the one that failed")
            .expect("the transmit ring is uncontended in tests");
        assert_eq!(accepted, 1);
        assert!(
            matches!(
                harness
                    .device
                    .try_transmit_scatter_immediate_on_pair(0, &[frame(&oversized)]),
                Err(IoError::InvalidBufferLength { .. })
            ),
            "the frame that failed returns its error once nothing is in flight behind it"
        );

        complete_tx(&harness, token);
        let reclaimed = harness
            .device
            .reclaim_transmit_completions_immediate_on_pair(0, 8)
            .expect("the completion is well formed")
            .expect("the transmit ring is uncontended in tests");
        assert_eq!(reclaimed, 1);
        let state = harness.device.queue_pairs[0]
            .tx_state
            .try_lock()
            .expect("uncontended");
        assert!(
            !state.tx_in_flight.get(usize::from(token)),
            "the first frame completed and its descriptor was released"
        );
    }

    fn complete_tx(harness: &NetHarness, token: u16) {
        harness.device.queue_pairs[0]
            .tx_state
            .try_lock()
            .expect("test transmit state is uncontended")
            .tx_queue
            .device_complete(token, 0);
    }

    #[test]
    fn quiesce_waits_for_the_frames_the_device_is_sending() {
        let harness = NetHarness::new(0);
        let token = send_one_frame(&harness);

        let mut passes = 0;
        harness
            .device
            .quiesce(|| {
                passes += 1;
                complete_tx(&harness, token);
                false
            })
            .expect("the device answers inside the deadline");
        assert_eq!(passes, 1);
        assert!(
            !harness.device.queue_pairs[0]
                .tx_state
                .try_lock()
                .expect("uncontended")
                .tx_in_flight
                .get(usize::from(token)),
            "the completion was reaped and its descriptor released"
        );
    }

    #[test]
    fn quiesce_gives_up_when_the_deadline_passes() {
        let harness = NetHarness::new(0);
        send_one_frame(&harness);

        assert_eq!(
            harness.device.quiesce(|| true),
            Err(QuiesceError::RequestsStillInFlight {
                device: DeviceType::Network,
                queue: 1,
                count: 1,
            })
        );
    }

    /// The device owned every receive slot but one, which the stack
    /// still holds: after the reset the device owns exactly those seven
    /// again, a completion written before the reset is gone, and the
    /// held slot goes back when the stack drops its frame.
    #[test]
    fn a_reset_device_gets_the_receive_slots_it_owned_back() {
        let harness = NetHarness::new(0);
        let payload = [0x5a_u8; 128];
        let frame = harness
            .deliver_chain(0, RxDeviceHeader::default(), &[&payload])
            .expect("a well-formed frame is accepted")
            .expect("the driver should deliver the frame");
        // A frame the device wrote that nobody has read yet.
        harness.complete_rx(
            1,
            DeviceRxBuffer {
                header: Some(RxDeviceHeader::default()),
                payload: &payload,
            },
        );
        harness
            .device
            .quiesce(|| false)
            .expect("nothing is being sent");

        harness.device.transport.reset_behind_the_driver();
        assert_eq!(
            harness.device.reinitialize(|| false),
            Ok(DeviceReset {
                device: DeviceType::Network
            })
        );

        let in_ring = |harness: &NetHarness| {
            harness.device.queue_pairs[0]
                .rx_state
                .try_lock()
                .expect("uncontended")
                .rx_queue
                .in_flight_chains()
        };
        assert_eq!(in_ring(&harness), 7, "the loaned slot is not posted");
        assert!(
            harness.receive().expect("the ring is readable").is_none(),
            "the frame written before the reset belonged to the old ring"
        );

        drop(frame);
        assert!(harness.receive().expect("the ring is readable").is_none());
        assert_eq!(in_ring(&harness), 8, "the returned slot is posted again");
        assert_eq!(
            harness.device.transport.driver_features(),
            harness.device.features().bits()
        );
        assert_eq!(harness.device.transport.driver_reset_count(), 2);
    }

    #[test]
    fn a_device_that_offers_fewer_features_after_the_reset_is_refused() {
        let harness = NetHarness::new(NET_FEATURE_CSUM);
        harness.device.transport.withdraw_features(NET_FEATURE_CSUM);
        assert_eq!(
            harness.device.reinitialize(|| false),
            Err(ReinitError::Renegotiate(
                RenegotiateError::FeatureWithdrawn {
                    device: DeviceType::Network,
                    bit: 0,
                }
            ))
        );
    }

    #[test]
    fn a_device_with_another_hardware_address_is_refused() {
        let harness = NetHarness::with_config(0, |transport| {
            transport.set_config_u32(0, 0x1234_5652);
        });
        harness.device.transport.set_config_u32(0, 0x1234_5653);
        assert_eq!(
            harness.device.reinitialize(|| false),
            Err(ReinitError::DeviceChanged {
                device: DeviceType::Network,
                what: "the hardware address",
            })
        );
    }

    /// Plays the device on the control queue: answers the command the
    /// driver has outstanding with `ack`.
    fn answer_control(device: &VirtioNetDevice<FakeTransport>, ack: u8) {
        let state = device
            .control
            .as_ref()
            .expect("the device negotiated a control queue")
            .lock();
        if let Some(&token) = state.queue.device_in_flight_heads().first() {
            state.queue.device_respond(token, &[ack]);
            state.queue.device_complete(token, 1);
        }
    }

    fn control_device() -> VirtioNetDevice<FakeTransport> {
        VirtioNetDevice::new(
            multiqueue_transport(NET_FEATURE_MQ | NET_FEATURE_CTRL_VQ, 4, &[]),
            QueuePairBudget::new(1),
        )
        .expect("a device with a control queue comes up")
    }

    #[test]
    fn a_control_command_is_acknowledged_nacked_or_given_up_on() {
        let device = control_device();

        assert!(
            device
                .send_set_vq_pairs(1, &mut || {
                    answer_control(&device, super::CTRL_ACK_OK);
                    false
                })
                .is_ok()
        );
        assert!(matches!(
            device.send_set_vq_pairs(1, &mut || {
                answer_control(&device, 1);
                false
            }),
            Err(super::ControlError::Device(IoError::DeviceFault))
        ));
        assert!(matches!(
            device.send_set_vq_pairs(1, &mut || true),
            Err(super::ControlError::TimedOut)
        ));
    }

    #[test]
    fn a_device_with_a_control_queue_has_it_programmed_again() {
        let device = control_device();
        device.quiesce(|| false).expect("the control queue is idle");

        device.transport.reset_behind_the_driver();
        assert_eq!(
            device.reinitialize(|| false),
            Ok(DeviceReset {
                device: DeviceType::Network
            })
        );

        let programmed = device
            .transport
            .programmed_queues()
            .iter()
            .filter(|queue| queue.index == 8)
            .count();
        assert_eq!(
            programmed, 2,
            "the control queue at 2 * 4, before and after"
        );
    }

    /// A two-pair device offering receive scaling and notification
    /// coalescing, built without the polled bring-up commands.
    fn steered_device() -> VirtioNetDevice<FakeTransport> {
        let transport = multiqueue_transport(
            NET_FEATURE_MQ
                | NET_FEATURE_CTRL_VQ
                | super::NET_FEATURE_RSS
                | super::NET_FEATURE_NOTF_COAL,
            2,
            &[],
        );
        // `rss_max_key_size` at 17 and the table length at 18..20 share
        // the dword at 16 with `duplex`.
        let key = u32::try_from(super::RSS_KEY_BYTES).unwrap();
        let table = u32::try_from(super::RSS_INDIRECTION_ENTRIES).unwrap();
        transport.set_config_u32(16, (key << 8) | (table << 16));
        transport.set_config_u32(20, super::NET_RSS_HASH_TYPES);
        VirtioNetDevice::build(transport, QueuePairBudget::new(2))
            .expect("a steered two-pair device comes up")
    }

    /// Plays the device on the control queue, recording the class and
    /// command of every request and acknowledging each with `ack`.
    fn recording_answers<'a>(
        device: &'a VirtioNetDevice<FakeTransport>,
        seen: &'a core::cell::RefCell<Vec<(u8, u8, usize)>>,
        ack: u8,
    ) -> impl FnMut() -> bool + 'a {
        move || {
            let state = device
                .control
                .as_ref()
                .expect("the device negotiated a control queue")
                .lock();
            if let Some(&token) = state.queue.device_in_flight_heads().first() {
                let request = state.queue.device_request(token);
                seen.borrow_mut()
                    .push((request[0], request[1], request.len() - 2));
                state.queue.device_respond(token, &[ack]);
                state.queue.device_complete(token, 1);
            }
            false
        }
    }

    /// A reset device has forgotten its receive steering and its
    /// coalescing; reinitialisation sends both again.
    #[test]
    fn a_reset_device_is_steered_and_coalesced_again() {
        let device = steered_device();
        device.quiesce(|| false).expect("the control queue is idle");
        device.transport.reset_behind_the_driver();

        let seen = core::cell::RefCell::new(Vec::new());
        assert_eq!(
            device.reinitialize(recording_answers(&device, &seen, super::CTRL_ACK_OK)),
            Ok(DeviceReset {
                device: DeviceType::Network
            })
        );
        let seen = seen.into_inner();
        assert_eq!(
            seen.iter()
                .map(|&(class, command, _)| (class, command))
                .collect::<Vec<_>>(),
            [
                (super::CTRL_CLASS_MQ, super::CTRL_CMD_MQ_RSS_CONFIG),
                (
                    super::CTRL_CLASS_NOTF_COAL,
                    super::CTRL_CMD_NOTF_COAL_RX_SET
                ),
                (
                    super::CTRL_CLASS_NOTF_COAL,
                    super::CTRL_CMD_NOTF_COAL_TX_SET
                ),
            ]
        );
        assert_eq!(seen[0].2, super::CTRL_RSS_CONFIG_PAYLOAD_BYTES);
    }

    #[test]
    fn a_device_that_advertises_another_pair_count_is_not_driven_again() {
        let device = steered_device();
        device.quiesce(|| false).expect("the control queue is idle");
        device.transport.reset_behind_the_driver();
        device
            .transport
            .set_config_u16(NET_CONFIG_MAX_VIRTQUEUE_PAIRS_OFFSET, 4);

        assert!(matches!(
            device.reinitialize(|| false),
            Err(ReinitError::DeviceChanged { .. })
        ));
    }

    /// A restore command the device never answers loses the device,
    /// and nothing drives it afterwards.
    #[test]
    fn a_device_lost_by_a_timed_out_restore_is_refused_afterwards() {
        let device = steered_device();
        device.quiesce(|| false).expect("the control queue is idle");
        device.transport.reset_behind_the_driver();

        assert!(device.reinitialize(|| true).is_err());
        assert_eq!(
            device.reinitialize(|| false),
            Err(ReinitError::DeviceLost {
                device: DeviceType::Network
            })
        );
    }

    /// Plays the device on the control queue, recording every request
    /// whole and acknowledging it.
    fn recording_requests<'a>(
        device: &'a VirtioNetDevice<FakeTransport>,
        seen: &'a core::cell::RefCell<Vec<Vec<u8>>>,
    ) -> impl FnMut() -> bool + 'a {
        move || {
            let state = device
                .control
                .as_ref()
                .expect("the device negotiated a control queue")
                .lock();
            if let Some(&token) = state.queue.device_in_flight_heads().first() {
                seen.borrow_mut().push(state.queue.device_request(token));
                state.queue.device_respond(token, &[super::CTRL_ACK_OK]);
                state.queue.device_complete(token, 1);
            }
            false
        }
    }

    /// The indirection table and the transmit-queue count a recorded
    /// `RSS_CONFIG` request carries.
    fn rss_request_layout(request: &[u8]) -> (Vec<u16>, u16) {
        assert_eq!(
            (request[0], request[1]),
            (super::CTRL_CLASS_MQ, super::CTRL_CMD_MQ_RSS_CONFIG)
        );
        // Class and command, then hash types (4), table mask (2) and the
        // unclassified queue (2) come before the table.
        let table_start = 2 + 4 + 2 + 2;
        let table = (0..super::RSS_INDIRECTION_ENTRIES)
            .map(|slot| {
                let at = table_start + 2 * slot;
                u16::from_le_bytes([request[at], request[at + 1]])
            })
            .collect();
        let tx_at = table_start + 2 * super::RSS_INDIRECTION_ENTRIES;
        (
            table,
            u16::from_le_bytes([request[tx_at], request[tx_at + 1]]),
        )
    }

    /// Taking a pair out of service tells a steering device the smaller
    /// count inside its RSS configuration, with every slot folded onto
    /// the live pairs; bringing it back restores the full table and
    /// programs the returning pair's coalescing again. A reset in
    /// between is told the count that was live, not the bring-up one.
    #[test]
    fn the_live_pair_count_is_programmed_and_survives_a_reset() {
        let device = steered_device();
        assert_eq!(device.active_queue_pair_count(), 2);

        let seen = core::cell::RefCell::new(Vec::new());
        device
            .program_active_pairs(1, &mut recording_requests(&device, &seen))
            .expect("the device takes the smaller count");
        assert_eq!(device.active_queue_pair_count(), 1);
        let requests = seen.take();
        assert_eq!(requests.len(), 1, "shrinking programs no coalescing");
        let (table, transmit_queues) = rss_request_layout(&requests[0]);
        assert!(table.iter().all(|queue| *queue == 0));
        assert_eq!(transmit_queues, 1);

        device.quiesce(|| false).expect("the control queue is idle");
        device.transport.reset_behind_the_driver();
        assert_eq!(
            device.reinitialize(recording_requests(&device, &seen)),
            Ok(DeviceReset {
                device: DeviceType::Network
            })
        );
        let (table, transmit_queues) = rss_request_layout(&seen.take()[0]);
        assert!(table.iter().all(|queue| *queue == 0));
        assert_eq!(transmit_queues, 1, "a reset keeps the live count");

        device
            .program_active_pairs(2, &mut recording_requests(&device, &seen))
            .expect("the device takes the full count back");
        let requests = seen.take();
        let (table, transmit_queues) = rss_request_layout(&requests[0]);
        for (slot, queue) in table.iter().enumerate() {
            assert_eq!(usize::from(*queue), slot % 2);
        }
        assert_eq!(transmit_queues, 2);
        assert_eq!(
            requests[1..]
                .iter()
                .map(|request| (request[0], request[1]))
                .collect::<Vec<_>>(),
            [
                (
                    super::CTRL_CLASS_NOTF_COAL,
                    super::CTRL_CMD_NOTF_COAL_RX_SET
                ),
                (
                    super::CTRL_CLASS_NOTF_COAL,
                    super::CTRL_CMD_NOTF_COAL_TX_SET
                ),
            ],
            "a pair that is live again has its coalescing programmed"
        );
    }

    /// A slot keeps its queue while that queue is live, and a slot whose
    /// queue is not live lands where the kernel folds that pair.
    #[test]
    fn a_shrunk_rss_table_moves_only_the_slots_of_pairs_no_longer_live() {
        for brought_up in 1..=8usize {
            for live in 1..=brought_up {
                for slot in 0..super::RSS_INDIRECTION_ENTRIES {
                    let full = super::rss_indirection_entry(slot, brought_up);
                    let queue = super::rss_live_queue(slot, brought_up, live);
                    assert!(queue < live);
                    if full < live {
                        assert_eq!(queue, full);
                    } else {
                        assert_eq!(queue, full % live);
                    }
                }
            }
        }
    }

    /// A device that cannot steer is told the live count through
    /// `VQ_PAIRS_SET`.
    #[test]
    fn an_unsteered_device_is_told_the_live_count_through_vq_pairs_set() {
        let device = VirtioNetDevice::build(
            multiqueue_transport(NET_FEATURE_MQ | NET_FEATURE_CTRL_VQ, 4, &[]),
            QueuePairBudget::new(4),
        )
        .expect("a four-pair device comes up");
        let seen = core::cell::RefCell::new(Vec::new());
        device
            .program_active_pairs(3, &mut recording_requests(&device, &seen))
            .expect("the device takes the smaller count");
        assert_eq!(
            seen.take(),
            [alloc::vec![
                super::CTRL_CLASS_MQ,
                super::CTRL_CMD_MQ_VQ_PAIRS_SET,
                3,
                0
            ]]
        );
        assert_eq!(device.active_queue_pair_count(), 3);
    }

    /// A pair's completions start on the processor its index names and
    /// follow it when steered; a pair index past the pairs is folded the
    /// way every other per-pair query folds it.
    #[test]
    fn a_steered_pair_names_its_new_owner() {
        let device = steered_device();
        assert_eq!(device.queue_pair_owner(1), ProcessorId::new(1));
        device.steer_pair(1, ProcessorId::new(5));
        assert_eq!(device.queue_pair_owner(1), ProcessorId::new(5));
        assert_eq!(device.queue_pair_owner(0), ProcessorId::new(0));
    }

    #[test]
    #[should_panic(expected = "asked to make 3 queue pairs live out of the 2")]
    fn more_live_pairs_than_were_brought_up_is_a_caller_bug() {
        let device = steered_device();
        let _ = device.program_active_pairs(3, &mut || false);
    }

    #[test]
    fn napi_poll_and_prepare_park_suppress_and_rearm_pair_interrupts() {
        let harness = NetHarness::new(VirtioFeatures::RING_EVENT_IDX.bits());
        let device = &harness.device;

        device.suppress_pair_interrupts(0);
        assert!(
            device.queue_pairs[0]
                .rx_state
                .lock()
                .rx_queue
                .interrupts_suppressed()
        );
        assert!(
            device.queue_pairs[0]
                .tx_state
                .lock()
                .tx_queue
                .interrupts_suppressed()
        );

        // Polling an empty pair keeps interrupts suppressed and does not wake.
        assert!(!device.poll_pair_completions(0));
        assert_eq!(device.queue_interrupts(0), 0);

        // Completing an RX frame is observed by `poll_pair_completions`
        // without taking a hardware interrupt, and wakes foreground waiters.
        let mark = device.interrupt_mark(0);
        harness.complete_chain(0, RxDeviceHeader::default(), &[&[0xaa; 64]]);
        assert!(device.poll_pair_completions(0));
        assert_eq!(
            device.queue_interrupts(0),
            0,
            "polled completion must not count as a hardware interrupt"
        );
        let mut fg = core::pin::pin!(device.wait_for_interrupt_since(0, mark));
        let waker = core::task::Waker::noop();
        let mut cx = core::task::Context::from_waker(waker);
        assert!(fg.as_mut().poll(&mut cx).is_ready());

        // Drain the frame, then prepare_pair_park must re-enable interrupts
        // and return false (safe to halt).
        let drained = harness.receive().expect("RX drain should succeed");
        assert!(drained.is_some());
        assert!(!device.prepare_pair_park(0));
        assert!(
            !device.queue_pairs[0]
                .rx_state
                .lock()
                .rx_queue
                .interrupts_suppressed()
        );
        assert!(
            !device.queue_pairs[0]
                .tx_state
                .lock()
                .tx_queue
                .interrupts_suppressed()
        );

        // If a completion lands while suppressed, prepare_pair_park must
        // abort parking (return true), keep interrupts suppressed, and wake.
        device.suppress_pair_interrupts(0);
        let mark = device.interrupt_mark(0);
        harness.complete_chain(1, RxDeviceHeader::default(), &[&[0xbb; 64]]);
        assert!(device.prepare_pair_park(0));
        assert!(
            device.queue_pairs[0]
                .rx_state
                .lock()
                .rx_queue
                .interrupts_suppressed()
        );
        let mut fg2 = core::pin::pin!(device.wait_for_interrupt_since(0, mark));
        assert!(fg2.as_mut().poll(&mut cx).is_ready());

        // Hotplug hand-off (`enable_pair_interrupts`) re-enables interrupts
        // unconditionally and wakes waiters when a completion is pending.
        let bg_mark = device.background_interrupt_mark(0);
        device.enable_pair_interrupts(0);
        assert!(
            !device.queue_pairs[0]
                .rx_state
                .lock()
                .rx_queue
                .interrupts_suppressed()
        );
        let mut bg = core::pin::pin!(device.wait_for_background_interrupt_since(0, bg_mark));
        assert!(bg.as_mut().poll(&mut cx).is_ready());
    }

    #[test]
    fn direct_waiter_wakes_ahead_of_background_waiter_and_hands_off_on_cancel() {
        let harness = NetHarness::new(VirtioFeatures::RING_EVENT_IDX.bits());
        let device = &harness.device;
        let waker = core::task::Waker::noop();
        let mut cx = core::task::Context::from_waker(waker);

        let fg_mark = device.interrupt_mark(0);
        let bg_mark = device.background_interrupt_mark(0);
        {
            let mut bg = core::pin::pin!(device.wait_for_background_interrupt_since(0, bg_mark));
            let mut direct = core::pin::pin!(device.wait_for_direct_interrupt_since(0, fg_mark));
            assert!(bg.as_mut().poll(&mut cx).is_pending());
            assert!(direct.as_mut().poll(&mut cx).is_pending());

            // A completion while a direct waiter is parked wakes only the
            // direct waiter, leaving the background waiter asleep.
            assert_eq!(
                device.queue_pairs[0]
                    .direct_waiters
                    .load(super::Ordering::SeqCst),
                1,
                "direct waiter must be registered while parked"
            );
            device.handle_interrupt_on(0);
            assert_eq!(
                device.queue_pairs[0].background_interrupts.generation(),
                bg_mark.queue,
                "background generation must not advance while direct waiter is parked"
            );
            assert_eq!(
                device.interrupts.generation(),
                bg_mark.device.expect("device mark"),
                "device-wide generation must not advance on handle_interrupt_on"
            );
            assert!(
                direct.as_mut().poll(&mut cx).is_ready(),
                "direct waiter must wake on the pair's completion"
            );
            assert_eq!(
                device.queue_pairs[0].background_interrupts.generation(),
                bg_mark.queue,
                "resolving direct waiter must not advance background generation"
            );
            assert!(
                bg.as_mut().poll(&mut cx).is_pending(),
                "background waiter must stay asleep while a direct waiter claimed the completion"
            );
        }

        // Once no direct waiter is parked, a completion wakes the background
        // waiter normally.
        let bg_mark2 = device.background_interrupt_mark(0);
        let mut bg2 = core::pin::pin!(device.wait_for_background_interrupt_since(0, bg_mark2));
        assert!(bg2.as_mut().poll(&mut cx).is_pending());
        device.handle_interrupt_on(0);
        assert!(bg2.as_mut().poll(&mut cx).is_ready());

        // Cancellation handoff: if a direct waiter is dropped before
        // resolving while a completion is pending on the ring, the
        // background waiter is woken immediately so nothing stalls.
        let fg_mark3 = device.interrupt_mark(0);
        let bg_mark3 = device.background_interrupt_mark(0);
        let mut bg3 = core::pin::pin!(device.wait_for_background_interrupt_since(0, bg_mark3));
        assert!(bg3.as_mut().poll(&mut cx).is_pending());
        {
            let mut cancelled =
                core::pin::pin!(device.wait_for_direct_interrupt_since(0, fg_mark3));
            assert!(cancelled.as_mut().poll(&mut cx).is_pending());
            harness.complete_chain(0, RxDeviceHeader::default(), &[&[0xcc; 64]]);
            assert!(device.poll_pair_completions(0));
            assert!(
                bg3.as_mut().poll(&mut cx).is_pending(),
                "background stays asleep while direct waiter is still live"
            );
            // Drop `cancelled` without polling it to Ready.
        }
        assert!(
            bg3.as_mut().poll(&mut cx).is_ready(),
            "dropping an unresolved direct waiter with pending completions must wake background"
        );
    }

    #[test]
    fn batched_mergeable_rx_drain_issues_single_rx_notify() {
        let harness = NetHarness::new(NET_FEATURE_MRG_RXBUF | NET_FEATURE_GUEST_TSO4);
        let head = [0x11u8; 64];
        let tail = [0x22u8; 64];
        for chain in 0..4u16 {
            harness.complete_chain(chain * 2, RxDeviceHeader::default(), &[&head, &tail]);
        }

        let kicks_before = harness.device.transport.kick_count();
        let mut received_lengths = Vec::new();
        let drained = harness
            .device
            .try_receive_frames_immediate_on_pair(0, 8, |frame| {
                received_lengths.push(frame.bytes.len());
            })
            .expect("RX ring is uncontended");

        assert!(drained.refusal.is_none());
        assert_eq!(drained.received, 4);
        assert_eq!(received_lengths, vec![128, 128, 128, 128]);
        assert_eq!(
            harness.device.transport.kick_count() - kicks_before,
            1,
            "draining four mergeable RX chains in one pass must coalesce RX notify into one kick"
        );
    }

    #[test]
    fn lock_free_poll_pair_completions_skips_ring_locks_while_idle() {
        let harness = NetHarness::new(VirtioFeatures::RING_EVENT_IDX.bits());
        let device = &harness.device;
        device.suppress_pair_interrupts(0);

        // While idle with interrupts suppressed, `poll_pair_completions`
        // must observe the empty used rings lock-free without touching
        // either ring mutex.
        {
            let _rx_guard = device.queue_pairs[0].rx_state.lock();
            let _tx_guard = device.queue_pairs[0].tx_state.lock();
            assert!(!device.poll_pair_completions(0));
        }

        // Once the device publishes a completion, `poll_pair_completions`
        // observes it immediately and wakes waiters.
        let mark = device.interrupt_mark(0);
        harness.complete_chain(0, RxDeviceHeader::default(), &[&[0xdd; 64]]);
        assert!(device.poll_pair_completions(0));
        let mut fg = core::pin::pin!(device.wait_for_interrupt_since(0, mark));
        let waker = core::task::Waker::noop();
        let mut cx = core::task::Context::from_waker(waker);
        assert!(fg.as_mut().poll(&mut cx).is_ready());

        let frame = harness
            .receive()
            .expect("RX drain should succeed")
            .expect("completed frame should be drained");
        assert_eq!(frame.bytes.as_ref(), &[0xdd; 64]);

        // After draining, the cursor is synced so idle polling stays lock-free.
        {
            let _rx_guard = device.queue_pairs[0].rx_state.lock();
            let _tx_guard = device.queue_pairs[0].tx_state.lock();
            assert!(!device.poll_pair_completions(0));
        }
    }
}
